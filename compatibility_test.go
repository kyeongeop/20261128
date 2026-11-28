package gateway

import (
	"crypto/tls"
	"testing"
)

func TestEvaluateBuiltinPolicyMatrix(t *testing.T) {
	fixtures, err := LoadLocalFixtures("testdata")
	if err != nil {
		t.Fatal(err)
	}
	profiles, err := BuiltinClientProfiles(fixtures.CAPEM)
	if err != nil {
		t.Fatal(err)
	}
	byName := make(map[string]ClientProfile)
	for _, profile := range profiles {
		byName[profile.Name] = profile
	}
	tests := []struct {
		domain  string
		profile string
		want    Outcome
		version uint16
	}{
		{"rsa.example.test", "tls12-rsa", OutcomeAllowed, tls.VersionTLS12},
		{"ecdsa.example.test", "modern-tls13", OutcomeAllowed, tls.VersionTLS13},
		{"dual.example.test", "tls12-ecdsa", OutcomeAllowed, tls.VersionTLS12},
		{"rsa.example.test", "tls12-rsa-aes256", OutcomePolicyRejected, 0},
		{"tls13.example.test", "tls12-rsa", OutcomePolicyRejected, 0},
		{"ecdsa.example.test", "rsa-cert-only", OutcomePolicyRejected, 0},
		{"rsa.example.test", "legacy-tls10", OutcomeClientUnsupported, 0},
	}
	for _, test := range tests {
		profile := byName[test.profile]
		decision := fixtures.Matrix.Evaluate(
			test.domain, profile.Capabilities(), tls.VersionTLS12, tls.VersionTLS13)
		if decision.Outcome != test.want {
			t.Fatalf("%s/%s outcome = %s (%s), want %s",
				test.domain, test.profile, decision.Outcome, decision.Reason, test.want)
		}
		if test.version != 0 && decision.Version != test.version {
			t.Fatalf("%s/%s version = %s, want %s",
				test.domain, test.profile, VersionName(decision.Version), VersionName(test.version))
		}
	}
}

func TestClassifyClientError(t *testing.T) {
	if got := ClassifyClientError(&tls.CertificateVerificationError{Err: errTest{}}, OutcomePolicyRejected); got != OutcomeCertificateError {
		t.Fatalf("certificate verification classified as %s", got)
	}
	if got := ClassifyClientError(NewCompatibilityError(OutcomeClientUnsupported, "old client", nil), OutcomePolicyRejected); got != OutcomeClientUnsupported {
		t.Fatalf("classified error changed outcome to %s", got)
	}
	if got := ClassifyClientError(errTest{}, OutcomeClientUnsupported); got != OutcomeClientUnsupported {
		t.Fatalf("fallback classification = %s", got)
	}
}

type errTest struct{}

func (errTest) Error() string { return "test error" }
