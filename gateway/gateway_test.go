package gateway

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func fakeConnectionState(cert *x509.Certificate) tls.ConnectionState {
	return tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
}

// startTestGateway brings up a real TLS listener on a loopback port.
func startTestGateway(t *testing.T, pki *testPKI, notifier Notifier) (*Gateway, string) {
	t.Helper()
	serverConfig, err := pki.serverTLSConfig()
	if err != nil {
		t.Fatalf("server tls config: %v", err)
	}
	gw := NewGateway(serverConfig, notifier)
	listener, err := gw.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { listener.Close() })

	go func() {
		_ = gw.Serve(listener, func(conn net.Conn) {
			defer conn.Close()
			// Echo so a fully accepted connection has observable data;
			// revoked handshakes never reach this handler.
			_, _ = io.Copy(conn, conn)
		})
	}()
	return gw, listener.Addr().String()
}

// assertBlocked verifies the gateway refuses a revoked client. TLS 1.3 lets
// a client complete its local handshake before the server's final verdict is
// observed, so the authoritative assertion is that no application data can
// flow: the server-side handshake fails and the connection is closed.
func assertBlocked(t *testing.T, tlsConfig *tls.Config, addr string) {
	t.Helper()
	conn, err := dialHandshake(tlsConfig, addr)
	if err != nil {
		return // clean rejection at the handshake layer
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte("ping")); err != nil {
		return
	}
	buf := make([]byte, 4)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("revoked client exchanged application data; connection must be rejected")
	}
}

func TestGateway_HandshakeRejectedAfterRevocation(t *testing.T) {
	pki, err := newTestPKI()
	if err != nil {
		t.Fatalf("pki: %v", err)
	}
	certA, err := pki.newClientCert(1001, "svc-a", []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	if err != nil {
		t.Fatalf("cert a: %v", err)
	}
	_, err = pki.newClientCert(1002, "svc-b", []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	if err != nil {
		t.Fatalf("cert b: %v", err)
	}

	gw, addr := startTestGateway(t, pki, nil)

	conn, err := dialHandshake(pki.clientTLSConfig("svc-a"), addr)
	if err != nil {
		t.Fatalf("handshake before revocation must succeed: %v", err)
	}
	conn.Close()

	if _, err := gw.RevokeCertificate(certA, nil, "incident"); err != nil {
		t.Fatalf("revoke: %v", err)
	}

	assertBlocked(t, pki.clientTLSConfig("svc-a"), addr)

	// A different, non-revoked certificate must still reach the backend.
	connB, err := dialHandshake(pki.clientTLSConfig("svc-b"), addr)
	if err != nil {
		t.Fatalf("unrelated client must still handshake: %v", err)
	}
	connB.Close()

	// Un-revocation restores access immediately.
	if err := gw.Unrevoke(certA.SerialNumber.Text(16)); err != nil {
		t.Fatalf("unrevoke: %v", err)
	}
	connAgain, err := dialHandshake(pki.clientTLSConfig("svc-a"), addr)
	if err != nil {
		t.Fatalf("handshake after unrevoke must succeed: %v", err)
	}
	connAgain.Close()
}

func TestGateway_RevokedConnectionCarriesNoApplicationData(t *testing.T) {
	pki, err := newTestPKI()
	if err != nil {
		t.Fatalf("pki: %v", err)
	}
	cert, err := pki.newClientCert(1500, "svc-data", []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	if err != nil {
		t.Fatalf("cert: %v", err)
	}
	gw, addr := startTestGateway(t, pki, nil)

	// Sanity check: an accepted connection really does exchange data.
	good, err := dialHandshake(pki.clientTLSConfig("svc-data"), addr)
	if err != nil {
		t.Fatalf("initial handshake: %v", err)
	}
	if _, err := good.Write([]byte("ping")); err != nil {
		t.Fatalf("write before revoke: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := good.Read(buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo before revoke failed: data=%q err=%v", buf, err)
	}
	good.Close()

	if _, err := gw.RevokeCertificate(cert, nil, ""); err != nil {
		t.Fatalf("revoke: %v", err)
	}

	// Even if the TLS 1.3 client handshake completes locally, the gateway
	// closes the connection and no application data round-trips.
	for i := 0; i < 3; i++ {
		assertBlocked(t, pki.clientTLSConfig("svc-data"), addr)
	}
}

func TestGateway_CheckPeerReturnsRevocationError(t *testing.T) {
	pki, err := newTestPKI()
	if err != nil {
		t.Fatalf("pki: %v", err)
	}
	cert, err := pki.newClientCert(2001, "svc-c", []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	if err != nil {
		t.Fatalf("cert: %v", err)
	}
	gw := NewGateway(&tls.Config{}, nil)

	if err := gw.checkPeer(tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}); err != nil {
		t.Fatalf("valid peer before revocation: %v", err)
	}
	if _, err := gw.RevokeCertificate(cert, nil, ""); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	err = gw.checkPeer(tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}})
	if !errors.Is(err, ErrCertificateRevoked) {
		t.Fatalf("checkPeer error = %v, want ErrCertificateRevoked", err)
	}
}

func TestGateway_PurposeScopedRevocation(t *testing.T) {
	pki, err := newTestPKI()
	if err != nil {
		t.Fatalf("pki: %v", err)
	}
	dual, err := pki.newClientCert(3001, "svc-dual",
		[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth})
	if err != nil {
		t.Fatalf("cert: %v", err)
	}
	gw := NewGateway(&tls.Config{}, nil)

	if _, err := gw.RevokeCertificate(dual, []Purpose{PurposeCodeSigning}, ""); err != nil {
		t.Fatalf("revoke codeSigning: %v", err)
	}
	if err := gw.checkPeer(tls.ConnectionState{PeerCertificates: []*x509.Certificate{dual}}); err != nil {
		t.Fatalf("unrelated purpose must not block the handshake: %v", err)
	}

	if err := gw.Unrevoke(dual.SerialNumber.Text(16)); err != nil {
		t.Fatalf("unrevoke: %v", err)
	}
	if _, err := gw.RevokeCertificate(dual, []Purpose{PurposeClientAuth}, ""); err != nil {
		t.Fatalf("revoke clientAuth: %v", err)
	}
	if err := gw.checkPeer(tls.ConnectionState{PeerCertificates: []*x509.Certificate{dual}}); !errors.Is(err, ErrCertificateRevoked) {
		t.Fatalf("clientAuth-scoped revoke must block this cert: %v", err)
	}
}

func TestGateway_UnrevokeUnknownSerialIsSafe(t *testing.T) {
	pki, err := newTestPKI()
	if err != nil {
		t.Fatalf("pki: %v", err)
	}
	cert, err := pki.newClientCert(4001, "svc-d", []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	if err != nil {
		t.Fatalf("cert: %v", err)
	}
	gw := NewGateway(&tls.Config{}, nil)
	if _, err := gw.RevokeCertificate(cert, nil, ""); err != nil {
		t.Fatalf("revoke: %v", err)
	}

	if err := gw.Unrevoke("deadbeef"); !errors.Is(err, ErrUnknownSerial) {
		t.Fatalf("unknown unrevoke = %v, want ErrUnknownSerial", err)
	}
	if gw.Store().Len() != 1 {
		t.Fatalf("unknown-serial unrevoke must not remove the real record, len = %d", gw.Store().Len())
	}
	if err := gw.checkPeer(tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}); !errors.Is(err, ErrCertificateRevoked) {
		t.Fatalf("real revocation must stay intact: %v", err)
	}
}
