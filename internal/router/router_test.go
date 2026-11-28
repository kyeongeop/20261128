package router

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

// makeCert writes a self-signed cert/key pair into dir and returns the
// file names.
func makeCert(t *testing.T, dir, name, cn string, dns ...string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		DNSNames:              dns,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certFile := filepath.Join(dir, name+".pem")
	keyFile := filepath.Join(dir, name+"-key.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, _ := x509.MarshalECPrivateKey(key)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

// writeConfig builds a config JSON with one default cert and the given
// routes, and returns its path.
func writeConfig(t *testing.T, dir, policy string, routes []RouteEntry) string {
	t.Helper()
	defCert, defKey := makeCert(t, dir, "default", "default.local")
	cfg := Config{
		UnknownSNI: policy,
		Default:    CertRef{CertFile: defCert, KeyFile: defKey},
		Routes:     routes,
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "routes.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func routeEntry(t *testing.T, dir, name string, domains ...string) RouteEntry {
	t.Helper()
	certFile, keyFile := makeCert(t, dir, name, name, domains...)
	return RouteEntry{Domains: domains, CertFile: certFile, KeyFile: keyFile}
}

func hello(serverName string) *tls.ClientHelloInfo {
	return &tls.ClientHelloInfo{ServerName: serverName}
}

func certCN(t *testing.T, cert *tls.Certificate) string {
	t.Helper()
	if cert == nil || cert.Leaf == nil {
		t.Fatal("expected certificate with leaf")
	}
	return cert.Leaf.Subject.CommonName
}

func TestPriorityExactWildcardDefault(t *testing.T) {
	dir := t.TempDir()
	routes := []RouteEntry{
		routeEntry(t, dir, "api.example.com", "api.example.com"),
		routeEntry(t, dir, "star-apps", "*.apps.example.com"),
		routeEntry(t, dir, "star-example", "*.example.com"),
	}
	rt := NewRouter(testLogger())
	if err := rt.LoadConfig(writeConfig(t, dir, "default", routes)); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		sni, wantCN, wantReason string
	}{
		{"api.example.com", "api.example.com", "exact"},
		{"API.Example.COM.", "api.example.com", "exact"}, // case + trailing dot
		{"web.apps.example.com", "star-apps", "wildcard"},
		{"www.example.com", "star-example", "wildcard"},      // shorter wildcard
		{"a.b.apps.example.com", "default.local", "default"}, // multi-label: no wildcard match
		{"unknown.other.com", "default.local", "default"},
		{"", "default.local", "default"},
	}
	for _, tc := range cases {
		cert, err := rt.GetCertificate(hello(tc.sni))
		if err != nil {
			t.Fatalf("sni %q: %v", tc.sni, err)
		}
		if got := certCN(t, cert); got != tc.wantCN {
			t.Errorf("sni %q: cert CN = %q, want %q", tc.sni, got, tc.wantCN)
		}
		snap := rt.cur.Load()
		_, dec := snap.selectRoute(tc.sni)
		if dec.Reason != tc.wantReason {
			t.Errorf("sni %q: reason = %q, want %q", tc.sni, dec.Reason, tc.wantReason)
		}
	}
}

func TestUnknownSNIReject(t *testing.T) {
	dir := t.TempDir()
	routes := []RouteEntry{routeEntry(t, dir, "api.example.com", "api.example.com")}
	rt := NewRouter(testLogger())
	if err := rt.LoadConfig(writeConfig(t, dir, "reject", routes)); err != nil {
		t.Fatal(err)
	}

	if _, err := rt.GetCertificate(hello("evil.example.net")); err == nil {
		t.Error("unknown SNI: expected handshake rejection")
	}
	// Empty SNI still falls back to the default certificate.
	cert, err := rt.GetCertificate(hello(""))
	if err != nil {
		t.Fatalf("empty SNI: %v", err)
	}
	if got := certCN(t, cert); got != "default.local" {
		t.Errorf("empty SNI: CN = %q, want default.local", got)
	}
}

func TestReloadSwapsSnapshot(t *testing.T) {
	dir := t.TempDir()
	v1 := routeEntry(t, dir, "api-v1", "api.example.com")
	path := writeConfig(t, dir, "default", []RouteEntry{v1})

	rt := NewRouter(testLogger())
	if err := rt.LoadConfig(path); err != nil {
		t.Fatal(err)
	}
	oldCert, err := rt.GetCertificate(hello("api.example.com"))
	if err != nil {
		t.Fatal(err)
	}
	if got := certCN(t, oldCert); got != "api-v1" {
		t.Fatalf("before reload: CN = %q", got)
	}

	// Rewrite the config with a new certificate for the same domain.
	v2 := routeEntry(t, dir, "api-v2", "api.example.com")
	defCert, defKey := makeCert(t, dir, "default2", "default.local")
	cfg := Config{UnknownSNI: "default", Default: CertRef{defCert, defKey}, Routes: []RouteEntry{v2}}
	data, _ := json.Marshal(cfg)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := rt.LoadConfig(path); err != nil {
		t.Fatal(err)
	}

	newCert, err := rt.GetCertificate(hello("api.example.com"))
	if err != nil {
		t.Fatal(err)
	}
	if got := certCN(t, newCert); got != "api-v2" {
		t.Errorf("after reload: CN = %q, want api-v2", got)
	}
	// The certificate captured by an earlier handshake is untouched.
	if got := certCN(t, oldCert); got != "api-v1" {
		t.Errorf("old connection cert changed to %q", got)
	}
}

func TestReloadKeepsOldConfigOnError(t *testing.T) {
	dir := t.TempDir()
	v1 := routeEntry(t, dir, "api-v1", "api.example.com")
	path := writeConfig(t, dir, "default", []RouteEntry{v1})
	rt := NewRouter(testLogger())
	if err := rt.LoadConfig(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := rt.LoadConfig(path); err == nil {
		t.Fatal("expected error for broken config")
	}
	cert, err := rt.GetCertificate(hello("api.example.com"))
	if err != nil {
		t.Fatal(err)
	}
	if got := certCN(t, cert); got != "api-v1" {
		t.Errorf("after failed reload: CN = %q, want api-v1", got)
	}
}

// TestEndToEndHandshake runs real TLS handshakes over net.Pipe to
// verify rejection and selection behavior on the wire.
func TestEndToEndHandshake(t *testing.T) {
	dir := t.TempDir()
	routes := []RouteEntry{routeEntry(t, dir, "api.example.com", "api.example.com")}
	rt := NewRouter(testLogger())
	if err := rt.LoadConfig(writeConfig(t, dir, "reject", routes)); err != nil {
		t.Fatal(err)
	}
	serverCfg := &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: rt.GetCertificate,
	}

	handshake := func(sni string) error {
		serverConn, clientConn := net.Pipe()
		defer serverConn.Close()
		defer clientConn.Close()
		errCh := make(chan error, 1)
		go func() {
			s := tls.Server(serverConn, serverCfg)
			errCh <- s.Handshake()
		}()
		c := tls.Client(clientConn, &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         sni,
		})
		clientErr := c.Handshake()
		serverErr := <-errCh
		if clientErr != nil {
			return clientErr
		}
		return serverErr
	}

	if err := handshake("api.example.com"); err != nil {
		t.Errorf("known SNI handshake: %v", err)
	}
	if err := handshake("nope.example.net"); err == nil {
		t.Error("unknown SNI handshake: expected failure")
	}
}
