package preview

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"local/tlsgateway/internal/config"
)

func handshakeClient(ctx context.Context, cfg *config.Config, rec *config.Certificate, chain *Chain, client *config.Client) ClientResult {
	result := ClientResult{
		ClientID:   client.ID,
		ServerName: client.ServerName,
		Required:   client.Required(),
		PinStatus:  "not_configured",
	}
	minVersion, maxVersion, err := config.ClientTLSBounds(client)
	if err != nil {
		return failClient(result, err)
	}
	serverName := client.ServerName
	if serverName == "" && len(chain.Leaf.DNSNames) > 0 {
		serverName = chain.Leaf.DNSNames[0]
		result.ServerName = serverName
	}
	if serverName == "" {
		return failClient(result, fmt.Errorf("no server name available for SNI"))
	}

	roots, err := clientRootPool(cfg, client, chain)
	if err != nil {
		return failClient(result, err)
	}
	pins := normalizedPins(client.PinnedSPKI)
	if len(pins) > 0 {
		result.PinStatus = "mismatch"
	}

	serverALPN := append([]string(nil), rec.ALPN...)
	if len(serverALPN) == 0 {
		serverALPN = append([]string(nil), client.ALPN...)
	}
	serverCert := tls.Certificate{
		Certificate: certificateDERs(chain.Served),
		PrivateKey:  chain.LeafKey,
		Leaf:        chain.Leaf,
	}
	serverTLS := &tls.Config{
		Certificates:           []tls.Certificate{serverCert},
		MinVersion:             tls.VersionTLS12,
		MaxVersion:             tls.VersionTLS13,
		NextProtos:             serverALPN,
		SessionTicketsDisabled: true,
	}

	timeout := cfg.HandshakeTimeoutDuration()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return failClient(result, fmt.Errorf("open loopback listener: %w", err))
	}
	serverErr := make(chan error, 1)
	go func() {
		defer listener.Close()
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverErr <- acceptErr
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(timeout))
		tlsConn := tls.Server(conn, serverTLS)
		serverErr <- tlsConn.HandshakeContext(ctx)
	}()

	clientTLS := &tls.Config{
		ServerName: serverName,
		RootCAs:    roots,
		MinVersion: minVersion,
		MaxVersion: maxVersion,
		NextProtos: append([]string(nil), client.ALPN...),
	}
	if len(pins) > 0 {
		clientTLS.VerifyConnection = func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return fmt.Errorf("server sent no certificate")
			}
			got := spkiPin(state.PeerCertificates[0].RawSubjectPublicKeyInfo)
			for _, pin := range pins {
				if pinMatches(pin, got) {
					result.PinStatus = "matched"
					return nil
				}
			}
			return fmt.Errorf("SPKI pin mismatch: candidate sha256:%s is not pinned", got)
		}
	}

	dialer := &net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", listener.Addr().String(), clientTLS)
	if err != nil {
		_ = listener.Close()
		waitErr := waitServerErr(serverErr, timeout)
		if waitErr != nil && !isClosedError(waitErr) {
			return failClient(result, fmt.Errorf("%v (server: %v)", err, waitErr))
		}
		return failClient(result, err)
	}
	state := conn.ConnectionState()
	_ = conn.Close()
	waitErr := waitServerErr(serverErr, timeout)
	if waitErr != nil && !isClosedError(waitErr) {
		return failClient(result, fmt.Errorf("server handshake: %w", waitErr))
	}
	result.Status = "pass"
	result.TLSVersion = config.TLSVersionName(state.Version)
	result.ALPN = state.NegotiatedProtocol
	return result
}

func failClient(result ClientResult, err error) ClientResult {
	result.Status = "fail"
	result.Blocking = result.Required
	result.Reason = err.Error()
	return result
}

func clientRootPool(cfg *config.Config, client *config.Client, chain *Chain) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	added := false
	for _, path := range client.RootPaths(cfg) {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read client root %s: %w", path, err)
		}
		if !pool.AppendCertsFromPEM(raw) {
			return nil, fmt.Errorf("client root %s contains no certificates", path)
		}
		added = true
	}
	if client.TrustPreview {
		pool.AddCert(chain.Root)
		added = true
	}
	if !added {
		return nil, nil
	}
	return pool, nil
}

func waitServerErr(ch <-chan error, timeout time.Duration) error {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-ch:
		return err
	case <-timer.C:
		return fmt.Errorf("timed out waiting for loopback server handshake")
	}
}

func isClosedError(err error) bool {
	return err == nil || errors.Is(err, net.ErrClosed) ||
		strings.Contains(err.Error(), "use of closed network connection")
}

func certificateDERs(certs []*x509.Certificate) [][]byte {
	ders := make([][]byte, 0, len(certs))
	for _, cert := range certs {
		ders = append(ders, cert.Raw)
	}
	return ders
}

func normalizedPins(pins []string) []string {
	out := make([]string, 0, len(pins))
	for _, pin := range pins {
		pin = strings.TrimSpace(strings.ToLower(pin))
		pin = strings.TrimPrefix(pin, "sha256:")
		if pin != "" {
			out = append(out, pin)
		}
	}
	return out
}

func spkiPin(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

func pinMatches(configured, gotHex string) bool {
	if configured == gotHex {
		return true
	}
	decoded, err := base64.StdEncoding.DecodeString(configured)
	if err != nil {
		return false
	}
	return hex.EncodeToString(decoded) == gotHex
}
