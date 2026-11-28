package gateway

import (
	"context"
	"crypto/tls"
	"strings"
	"testing"
)

func TestBuiltinScenarioMatrix(t *testing.T) {
	fixtures, err := LoadLocalFixtures("testdata")
	if err != nil {
		t.Fatal(err)
	}
	gateway, err := NewGateway(fixtures.Matrix, fixtures.Certificates, GatewayOptions{})
	if err != nil {
		t.Fatal(err)
	}
	scenarios, err := BuiltinScenarios(fixtures.CAPEM)
	if err != nil {
		t.Fatal(err)
	}
	results, err := RunScenarios(context.Background(), gateway, scenarios)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != len(scenarios) {
		t.Fatalf("got %d results for %d scenarios", len(results), len(scenarios))
	}
	outcomes := make(map[Outcome]int)
	for _, result := range results {
		if !result.Pass() {
			t.Errorf("%s did not pass: %+v", result.Scenario, result)
		}
		outcomes[result.Outcome]++
		switch result.Outcome {
		case OutcomeAllowed:
			if result.Version == 0 || result.CipherSuite == 0 || result.CertificateType == "" {
				t.Errorf("%s missing negotiated details: %+v", result.Scenario, result)
			}
		case OutcomePolicyRejected, OutcomeClientUnsupported:
			if result.Reason == "" {
				t.Errorf("%s missing rejection reason", result.Scenario)
			}
		case OutcomeCertificateError:
			if !strings.Contains(strings.ToLower(result.ClientError), "certificate") &&
				!strings.Contains(strings.ToLower(result.Reason), "certificate") {
				t.Errorf("%s missing certificate error detail: %+v", result.Scenario, result)
			}
		}
	}
	for _, outcome := range []Outcome{
		OutcomeAllowed,
		OutcomePolicyRejected,
		OutcomeClientUnsupported,
		OutcomeCertificateError,
	} {
		if outcomes[outcome] == 0 {
			t.Errorf("built-in matrix does not cover outcome %s", outcome)
		}
	}
}

func TestNegotiatedTLS12SuiteIsPinned(t *testing.T) {
	fixtures, err := LoadLocalFixtures("testdata")
	if err != nil {
		t.Fatal(err)
	}
	gateway, err := NewGateway(fixtures.Matrix, fixtures.Certificates, GatewayOptions{})
	if err != nil {
		t.Fatal(err)
	}
	scenarios, err := BuiltinScenarios(fixtures.CAPEM)
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range scenarios {
		if scenario.Name != "tls12-rsa-allowed" {
			continue
		}
		result, err := RunScenario(context.Background(), gateway, scenario)
		if err != nil {
			t.Fatal(err)
		}
		if result.Outcome != OutcomeAllowed ||
			result.Version != tls.VersionTLS12 ||
			result.CipherSuite != tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 ||
			result.CertificateType != CertificateRSA {
			t.Fatalf("unexpected negotiation: %+v", result)
		}
		return
	}
	t.Fatal("tls12-rsa-allowed scenario not found")
}

func TestUnknownSNIIsPolicyRejected(t *testing.T) {
	fixtures, err := LoadLocalFixtures("testdata")
	if err != nil {
		t.Fatal(err)
	}
	gateway, err := NewGateway(fixtures.Matrix, fixtures.Certificates, GatewayOptions{})
	if err != nil {
		t.Fatal(err)
	}
	profiles, err := BuiltinClientProfiles(fixtures.CAPEM)
	if err != nil {
		t.Fatal(err)
	}
	scenario := Scenario{
		Name:     "unknown-sni",
		Domain:   "unknown.example.test",
		Profile:  profiles[0],
		Expected: OutcomePolicyRejected,
	}
	result, err := RunScenario(context.Background(), gateway, scenario)
	if err != nil {
		t.Fatal(err)
	}
	if result.Outcome != OutcomePolicyRejected ||
		!strings.Contains(result.Reason, "policy matrix") {
		t.Fatalf("unexpected unknown-SNI result: %+v", result)
	}
}

func TestPartialTLS13AllowlistIsRejected(t *testing.T) {
	fixtures, err := LoadLocalFixtures("testdata")
	if err != nil {
		t.Fatal(err)
	}
	policy, _ := fixtures.Matrix.Lookup("tls13.example.test")
	policy.AllowedCipherSuites = []uint16{tls.TLS_AES_128_GCM_SHA256}
	matrix := NewMatrix()
	matrix.SetDomain("tls13.example.test", policy)
	_, err = NewGateway(matrix, fixtures.Certificates, GatewayOptions{})
	if err == nil || !strings.Contains(err.Error(), "cannot restrict TLS 1.3 cipher suites") {
		t.Fatalf("expected TLS 1.3 allowlist limitation, got %v", err)
	}
}
