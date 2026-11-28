package gateway

import (
	"crypto/tls"
	"strings"
	"testing"
)

func TestParseVersionAndCipherSuiteNames(t *testing.T) {
	versions := map[string]uint16{
		"TLS1.0":  tls.VersionTLS10,
		"TLS 1.1": tls.VersionTLS11,
		"tls1_2":  tls.VersionTLS12,
		"1.3":     tls.VersionTLS13,
	}
	for input, want := range versions {
		got, err := ParseVersion(input)
		if err != nil {
			t.Fatalf("ParseVersion(%q): %v", input, err)
		}
		if got != want {
			t.Fatalf("ParseVersion(%q) = %s, want %s", input, VersionName(got), VersionName(want))
		}
	}
	suite, err := ParseCipherSuite("tls_ecdhe_rsa_with_aes_128_gcm_sha256")
	if err != nil {
		t.Fatal(err)
	}
	if suite != tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 {
		t.Fatalf("unexpected suite %s", CipherSuiteName(suite))
	}
}

func TestParseMatrixAndWildcardLookup(t *testing.T) {
	input := []byte(`{
	  "default": {
	    "min_version": "TLS1.2",
	    "certificate_types": ["rsa"]
	  },
	  "domains": {
	    "api.example.test": {
	      "min_version": "TLS1.3",
	      "allowed_cipher_suites": [
	        "TLS_AES_128_GCM_SHA256",
	        "TLS_AES_256_GCM_SHA384",
	        "TLS_CHACHA20_POLY1305_SHA256"
	      ],
	      "certificate_types": ["ecdsa"]
	    },
	    "*.edge.example.test": {
	      "min_version": "TLS1.2",
	      "max_version": "TLS1.2",
	      "allowed_cipher_suites": ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"]
	    }
	  }
	}`)
	matrix, err := ParseMatrix(input)
	if err != nil {
		t.Fatal(err)
	}
	policy, ok := matrix.Lookup("API.EXAMPLE.TEST.")
	if !ok {
		t.Fatal("exact domain not found")
	}
	if min, _ := policy.Versions(); min != tls.VersionTLS13 {
		t.Fatalf("min version = %s", VersionName(min))
	}
	if len(policy.CertificateTypes) != 1 || policy.CertificateTypes[0] != CertificateECDSA {
		t.Fatalf("certificate types = %v", policy.CertificateTypes)
	}
	if _, ok := matrix.Lookup("a.edge.example.test"); !ok {
		t.Fatal("wildcard domain not found")
	}
	if policy, ok := matrix.Lookup("a.b.edge.example.test"); !ok ||
		len(policy.CertificateTypes) != 1 || policy.CertificateTypes[0] != CertificateRSA {
		t.Fatalf("wildcard matched more than one label or default missing: %+v, %v", policy, ok)
	}
	if policy, ok := matrix.Lookup("unknown.example.test"); !ok || policy.CertificateTypes[0] != CertificateRSA {
		t.Fatalf("default policy not applied: %+v, %v", policy, ok)
	}
}

func TestPolicyValidationRejectsUnusableAllowlist(t *testing.T) {
	policy := DomainPolicy{
		MinVersion:          tls.VersionTLS12,
		MaxVersion:          tls.VersionTLS13,
		AllowedCipherSuites: []uint16{tls.TLS_AES_128_GCM_SHA256},
	}
	if err := policy.Validate(); err != nil {
		t.Fatalf("TLS 1.3-only policy should remain valid: %v", err)
	}
	min, max := policy.EffectiveVersions()
	if min != tls.VersionTLS13 || max != tls.VersionTLS13 {
		t.Fatalf("effective versions = %s-%s", VersionName(min), VersionName(max))
	}

	policy.MaxVersion = tls.VersionTLS12
	if err := policy.Validate(); err == nil || !strings.Contains(err.Error(), "no usable TLS version") {
		t.Fatalf("expected unusable version error, got %v", err)
	}
}
