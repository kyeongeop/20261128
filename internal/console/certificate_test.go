package console

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestAssessDeviceRisksAndTrust(t *testing.T) {
	now := time.Date(2026, time.November, 28, 9, 0, 0, 0, time.UTC)
	verified := now.Add(-24 * time.Hour)
	certificate := func(notAfter time.Time) Certificate {
		return Certificate{NotBefore: ptr(now.AddDate(-1, 0, 0)), NotAfter: ptr(notAfter)}
	}

	tests := []struct {
		name       string
		device     Device
		wantTrust  string
		wantRisk   []string
		absentRisk []string
	}{
		{
			name: "valid and recently verified",
			device: Device{
				Certificate: certificate(now.AddDate(1, 0, 0)), LastVerifiedAt: &verified,
			},
			wantTrust: TrustTrusted,
		},
		{
			name: "expiring and stale",
			device: Device{
				Certificate:    certificate(now.AddDate(0, 0, 10)),
				LastVerifiedAt: ptr(now.AddDate(0, 0, -120)),
			},
			wantTrust: TrustAttention,
			wantRisk:  []string{RiskCertificateExpiring, RiskVerificationStale},
		},
		{
			name: "expired certificate",
			device: Device{
				Certificate: certificate(now.AddDate(0, 0, -1)), LastVerifiedAt: &verified,
			},
			wantTrust: TrustAtRisk,
			wantRisk:  []string{RiskCertificateExpired},
		},
		{
			name:      "missing certificate and never verified",
			device:    Device{Certificate: Certificate{Status: CertificateMissing}},
			wantTrust: TrustUnverified,
			wantRisk:  []string{RiskCertificateMissing, RiskNeverVerified},
		},
		{
			name: "revoked",
			device: Device{
				Certificate: certificate(now.AddDate(1, 0, 0)), LastVerifiedAt: &verified, RevokedAt: &now,
			},
			wantTrust: TrustRevoked,
			wantRisk:  []string{RiskDeviceRevoked},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			status := evaluateCertificate(test.device.Certificate, now)
			risks, trust := assessDevice(test.device, status, now)
			if trust != test.wantTrust {
				t.Fatalf("trust status = %q, want %q (risks: %v)", trust, test.wantTrust, risks)
			}
			for _, risk := range test.wantRisk {
				if !containsString(risks, risk) {
					t.Errorf("missing risk %q in %v", risk, risks)
				}
			}
			for _, risk := range test.absentRisk {
				if containsString(risks, risk) {
					t.Errorf("unexpected risk %q in %v", risk, risks)
				}
			}
		})
	}
}

func TestParseCertificatePEM(t *testing.T) {
	now := time.Date(2026, time.November, 28, 9, 0, 0, 0, time.UTC)
	certificatePEM := testCertificatePEM(t, now.Add(-time.Hour), now.AddDate(1, 0, 0))

	certificate, err := parseCertificatePEM(certificatePEM, now)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	if certificate.Status != CertificateValid {
		t.Errorf("status = %q, want %q", certificate.Status, CertificateValid)
	}
	if !strings.HasPrefix(certificate.Fingerprint, "SHA256:") {
		t.Errorf("fingerprint = %q, want SHA256 prefix", certificate.Fingerprint)
	}
	if certificate.NotAfter == nil || !certificate.NotAfter.Equal(now.AddDate(1, 0, 0)) {
		t.Errorf("notAfter = %v", certificate.NotAfter)
	}
}

func testCertificatePEM(t *testing.T, notBefore, notAfter time.Time) string {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "test-device"},
		Issuer:       pkix.Name{CommonName: "test-device"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, publicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func ptr[T any](value T) *T {
	return &value
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}
