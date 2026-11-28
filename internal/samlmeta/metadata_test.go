package samlmeta

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"
)

type testCertificate struct {
	encoded     string
	fingerprint string
	notBefore   time.Time
	notAfter    time.Time
}

func newTestCertificate(t *testing.T, notBefore, notAfter time.Time) testCertificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate test key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-idp"},
		NotBefore:    notBefore.UTC(),
		NotAfter:     notAfter.UTC(),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create test certificate: %v", err)
	}
	sum := sha256.Sum256(der)
	return testCertificate{
		encoded:     base64.StdEncoding.EncodeToString(der),
		fingerprint: hex.EncodeToString(sum[:]),
		notBefore:   template.NotBefore,
		notAfter:    template.NotAfter,
	}
}

func entityMetadata(entityID, validUntil string, certificates ...testCertificate) string {
	var descriptors strings.Builder
	for _, certificate := range certificates {
		fmt.Fprintf(&descriptors, `
      <md:KeyDescriptor use="signing">
        <ds:KeyInfo><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo>
      </md:KeyDescriptor>`, certificate.encoded)
	}
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"
  xmlns:ds="http://www.w3.org/2000/09/xmldsig#"
  entityID="%s" validUntil="%s" cacheDuration="PT24H">
  <md:IDPSSODescriptor WantAuthnRequestsSigned="true">
    %s
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/sso/redirect"/>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.com/sso/post"/>
    <md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/slo"/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>`, entityID, validUntil, descriptors.String())
}

func TestParseEntityDescriptor(t *testing.T) {
	notBefore := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	certificate := newTestCertificate(t, notBefore, notBefore.Add(48*time.Hour))
	xmlData := entityMetadata("https://idp.example.com/metadata", "2026-12-31T00:00:00Z", certificate)

	metadata, err := Parse([]byte(xmlData))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if metadata.EntityID != "https://idp.example.com/metadata" {
		t.Fatalf("EntityID = %q", metadata.EntityID)
	}
	if metadata.ValidUntil == nil || !metadata.ValidUntil.Equal(time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("ValidUntil = %v", metadata.ValidUntil)
	}
	if metadata.CacheDuration != "PT24H" {
		t.Fatalf("CacheDuration = %q", metadata.CacheDuration)
	}
	if len(metadata.SigningCerts) != 1 {
		t.Fatalf("len(SigningCerts) = %d", len(metadata.SigningCerts))
	}
	parsed := metadata.SigningCerts[0]
	if parsed.FingerprintSHA256 != certificate.fingerprint {
		t.Fatalf("fingerprint = %q, want %q", parsed.FingerprintSHA256, certificate.fingerprint)
	}
	if !parsed.NotBefore.Equal(certificate.notBefore) || !parsed.NotAfter.Equal(certificate.notAfter) {
		t.Fatalf("certificate validity = %v..%v", parsed.NotBefore, parsed.NotAfter)
	}
	if len(metadata.SingleSignOn) != 2 {
		t.Fatalf("len(SingleSignOn) = %d", len(metadata.SingleSignOn))
	}
	if len(metadata.SingleLogout) != 1 || metadata.SingleLogout[0].Location != "https://idp.example.com/slo" {
		t.Fatalf("SingleLogout = %#v", metadata.SingleLogout)
	}
}
