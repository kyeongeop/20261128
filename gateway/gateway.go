package gateway

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"net"
)

// ErrCertificateRevoked is the handshake error returned when a presented
// client certificate matches a live revocation record.
var ErrCertificateRevoked = errors.New("gateway: client certificate has been revoked")

// Gateway is a local TLS gateway that authenticates clients with client
// certificates and rejects new handshakes for revoked certificates. It owns
// the in-memory revocation store and pushes revocation events to backends.
type Gateway struct {
	store    *Store
	notifier Notifier
	config   *tls.Config
}

// NewGateway wraps tlsConfig for client-certificate enforcement and
// revocation checking. The returned config requires and verifies a client
// certificate on every handshake. notifier may be nil when no backend
// session cleanup is needed.
func NewGateway(tlsConfig *tls.Config, notifier Notifier) *Gateway {
	store := NewStore()
	if tlsConfig == nil {
		tlsConfig = &tls.Config{}
	}
	config := tlsConfig.Clone()
	config.ClientAuth = tls.RequireAndVerifyClientCert
	// Disable session resumption: a resumed handshake does not re-verify the
	// client certificate, so it could bypass an immediate revocation. Forcing
	// a full handshake on every connection guarantees checkPeer sees the
	// presented certificate and the live revocation list each time.
	config.SessionTicketsDisabled = true
	config.ClientSessionCache = nil

	g := &Gateway{store: store, notifier: notifier, config: config}
	config.VerifyConnection = g.checkPeer
	return g
}

// Store exposes the revocation store for inspection and tests.
func (g *Gateway) Store() *Store { return g.store }

// TLSConfig returns the configured *tls.Config, ready for tls.NewListener.
func (g *Gateway) TLSConfig() *tls.Config { return g.config }

// checkPeer is installed as tls.Config.VerifyConnection. Chain and
// certificate-chain verification have already run by the time this is
// invoked; here we only enforce the live revocation list, so a revocation
// takes effect for every new handshake immediately.
func (g *Gateway) checkPeer(connState tls.ConnectionState) error {
	if len(connState.PeerCertificates) == 0 {
		return errors.New("gateway: no client certificate presented")
	}
	leaf := connState.PeerCertificates[0]
	serial := leaf.SerialNumber.Text(16)

	// A certificate with no EKU extension is valid for every purpose, so the
	// only meaningful check is against an any-purpose revocation.
	ekus := leaf.ExtKeyUsage
	if len(ekus) == 0 {
		ekus = []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
	}
	for _, eku := range ekus {
		purpose := purposeForEKU(eku)
		if g.store.IsRevoked(serial, leaf.Subject, purpose) {
			return fmt.Errorf("%w: serial=%s purpose=%s", ErrCertificateRevoked, serial, purpose)
		}
	}
	return nil
}

// Listen creates a TLS listener that applies revocation checking to every
// incoming connection.
func (g *Gateway) Listen(network, addr string) (net.Listener, error) {
	raw, err := net.Listen(network, addr)
	if err != nil {
		return nil, err
	}
	return tls.NewListener(raw, g.config), nil
}

// Serve accepts connections on listener and runs each handler in its own
// goroutine. The TLS handshake is driven explicitly so that a revoked
// certificate is rejected before any application data can flow: in TLS 1.3 a
// client may finish its local handshake before observing the server's final
// authentication verdict, so the gateway must treat the server-side
// Handshake error as authoritative and close the connection.
func (g *Gateway) Serve(listener net.Listener, handler func(net.Conn)) error {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		go func(c net.Conn) {
			tlsConn, ok := c.(*tls.Conn)
			if !ok {
				c.Close()
				return
			}
			if err := tlsConn.Handshake(); err != nil {
				// Includes ErrCertificateRevoked from checkPeer.
				c.Close()
				return
			}
			if handler != nil {
				handler(c)
			}
		}(conn)
	}
}

// Revoke immediately revokes the certificate identified by serial for the
// given subject and purposes. From this call onward every new TLS handshake
// presenting that certificate is rejected at the gateway.
//
// The first revocation for a serial notifies every backend to purge sessions
// owned by the certificate. Repeated revocation of the same serial is
// idempotent: the existing record is returned, no backend notification is
// re-sent and no other certificate's state is touched.
func (g *Gateway) Revoke(serial string, subject pkix.Name, purposes []Purpose, reason string) (Revocation, error) {
	record, existed, err := g.store.Revoke(serial, subject, purposes, reason)
	if err != nil {
		return Revocation{}, err
	}
	if !existed && g.notifier != nil {
		// Notification failure must not roll back the revocation: the
		// gateway keeps rejecting new handshakes regardless. The error is
		// surfaced so operators can retry backend cleanup.
		if notifyErr := g.notifier.Notify(BackendMessage{
			Type:     "revoke",
			Serial:   serial,
			Subject:  subject.String(),
			Purposes: record.Purposes,
			Reason:   reason,
			At:       record.RevokedAt,
		}); notifyErr != nil {
			return record, notifyErr
		}
	}
	return record, nil
}

// RevokeCertificate is a convenience wrapper that derives serial, subject and
// (when purposes is empty) purpose set directly from a parsed certificate.
func (g *Gateway) RevokeCertificate(cert *x509.Certificate, purposes []Purpose, reason string) (Revocation, error) {
	if cert == nil {
		return Revocation{}, errors.New("gateway: certificate is nil")
	}
	if len(purposes) == 0 {
		for _, eku := range cert.ExtKeyUsage {
			purposes = append(purposes, purposeForEKU(eku))
		}
		if len(purposes) == 0 {
			purposes = []Purpose{PurposeAny}
		}
	}
	return g.Revoke(cert.SerialNumber.Text(16), cert.Subject, purposes, reason)
}

// Unrevoke removes a live revocation and notifies backends. An unknown
// serial returns ErrUnknownSerial without mutating any state and without
// contacting backends.
func (g *Gateway) Unrevoke(serial string) error {
	record, err := g.store.Unrevoke(serial)
	if err != nil {
		return err
	}
	if g.notifier != nil {
		if err := g.notifier.Notify(BackendMessage{
			Type:     "unrevoke",
			Serial:   serial,
			Subject:  record.Subject.String(),
			Purposes: record.Purposes,
			At:       record.RevokedAt,
		}); err != nil {
			return err
		}
	}
	return nil
}
