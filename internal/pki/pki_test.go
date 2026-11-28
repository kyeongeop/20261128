package pki

import (
	"crypto/x509"
	"testing"
	"time"
)

func TestAuthorityPEMRoundTripAndServerCertificate(t *testing.T) {
	authority, err := NewAuthority("round-trip-ca")
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := authority.KeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadAuthority(authority.CertificatePEM(), keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	serverCertificate, err := loaded.IssueServerCertificate([]string{"localhost", "127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(serverCertificate.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(loaded.Certificate())
	if _, err := leaf.Verify(x509.VerifyOptions{
		DNSName:   "localhost",
		Roots:     roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		t.Fatalf("server certificate did not verify: %v", err)
	}
}

func TestServiceURIExactMatch(t *testing.T) {
	if got := ServiceURI("payments").String(); got != "spiffe://local-gateway/service/payments" {
		t.Fatalf("ServiceURI() = %q", got)
	}
}
