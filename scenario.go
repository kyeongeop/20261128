package gateway

import (
	"crypto/tls"
	"crypto/x509"
)

// Scenario is one domain/client pair in the compatibility matrix.
type Scenario struct {
	Name             string
	Domain           string
	Description      string
	Profile          ClientProfile
	Expected         Outcome
	ExpectedVersion  uint16
	ExpectedCipher   uint16
	ExpectedCertType CertificateType
}

// ScenarioResult is the observed result of a live local handshake.
type ScenarioResult struct {
	Scenario         string
	Domain           string
	Expected         Outcome
	Outcome          Outcome
	ExpectedVersion  uint16
	ExpectedCipher   uint16
	ExpectedCertType CertificateType
	Reason           string
	Version          uint16
	CipherSuite      uint16
	CertificateType  CertificateType
	ClientError      string
	ServerError      string
}

// Pass reports whether the observed outcome and negotiation details match the
// scenario's expectations.
func (r ScenarioResult) Pass() bool {
	if r.Outcome != r.Expected {
		return false
	}
	if r.ExpectedVersion != 0 && r.Version != r.ExpectedVersion {
		return false
	}
	if r.ExpectedCipher != 0 && r.CipherSuite != r.ExpectedCipher {
		return false
	}
	if r.ExpectedCertType != "" && r.CertificateType != r.ExpectedCertType {
		return false
	}
	return true
}

// BuiltinClientProfiles returns the client profiles used by the local matrix.
// The CA pool is the local test root; the untrusted profile deliberately uses
// an empty pool.
func BuiltinClientProfiles(caPEM []byte) ([]ClientProfile, error) {
	roots, err := LoadClientRoots(caPEM)
	if err != nil {
		return nil, err
	}
	untrusted := ClientProfile{
		Name:             "untrusted-ca",
		Description:      "TLS 1.2 RSA client with an empty trust store",
		MinVersion:       tls.VersionTLS12,
		MaxVersion:       tls.VersionTLS12,
		CipherSuites:     []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
		CertificateTypes: []CertificateType{CertificateRSA},
		RootCAs:          x509EmptyPool(),
	}
	return []ClientProfile{
		{
			Name:        "modern-tls13",
			Description: "TLS 1.2-1.3 client accepting RSA and ECDSA certificates",
			MinVersion:  tls.VersionTLS12,
			MaxVersion:  tls.VersionTLS13,
			RootCAs:     roots,
		},
		{
			Name:             "tls12-rsa",
			Description:      "TLS 1.2 RSA client (AES-128-GCM)",
			MinVersion:       tls.VersionTLS12,
			MaxVersion:       tls.VersionTLS12,
			CipherSuites:     []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
			CertificateTypes: []CertificateType{CertificateRSA},
			RootCAs:          roots,
		},
		{
			Name:             "tls12-rsa-aes256",
			Description:      "TLS 1.2 RSA client restricted to AES-256-GCM",
			MinVersion:       tls.VersionTLS12,
			MaxVersion:       tls.VersionTLS12,
			CipherSuites:     []uint16{tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384},
			CertificateTypes: []CertificateType{CertificateRSA},
			RootCAs:          roots,
		},
		{
			Name:             "tls12-ecdsa",
			Description:      "TLS 1.2 ECDSA client (AES-128-GCM)",
			MinVersion:       tls.VersionTLS12,
			MaxVersion:       tls.VersionTLS12,
			CipherSuites:     []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
			CertificateTypes: []CertificateType{CertificateECDSA},
			RootCAs:          roots,
		},
		{
			Name:             "tls13-ecdsa",
			Description:      "TLS 1.3 ECDSA-only client",
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CertificateTypes: []CertificateType{CertificateECDSA},
			RootCAs:          roots,
		},
		{
			Name:             "rsa-cert-only",
			Description:      "TLS 1.3 client that only accepts RSA certificates",
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CertificateTypes: []CertificateType{CertificateRSA},
			RootCAs:          roots,
		},
		{
			Name:             "legacy-tls10",
			Description:      "Legacy TLS 1.0 client",
			MinVersion:       tls.VersionTLS10,
			MaxVersion:       tls.VersionTLS10,
			CipherSuites:     []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA},
			CertificateTypes: []CertificateType{CertificateRSA},
			RootCAs:          roots,
		},
		untrusted,
	}, nil
}

// BuiltinScenarios returns the full local verification matrix.
func BuiltinScenarios(caPEM []byte) ([]Scenario, error) {
	profiles, err := BuiltinClientProfiles(caPEM)
	if err != nil {
		return nil, err
	}
	byName := make(map[string]ClientProfile, len(profiles))
	for _, profile := range profiles {
		byName[profile.Name] = profile
	}
	scenario := func(name, domain, profileName, description string, expected Outcome) Scenario {
		return Scenario{
			Name: name, Domain: domain, Profile: byName[profileName],
			Description: description, Expected: expected,
		}
	}
	scenarios := []Scenario{
		scenario("modern-to-ecdsa", "ecdsa.example.test", "modern-tls13",
			"modern client negotiates TLS 1.3 with an ECDSA certificate", OutcomeAllowed),
		scenario("tls12-rsa-allowed", "rsa.example.test", "tls12-rsa",
			"TLS 1.2 RSA allowlist intersects", OutcomeAllowed),
		scenario("tls12-ecdsa-dual", "dual.example.test", "tls12-ecdsa",
			"dual domain selects the ECDSA certificate", OutcomeAllowed),
		scenario("tls12-rsa-dual", "dual.example.test", "tls12-rsa",
			"dual domain selects the RSA certificate", OutcomeAllowed),
		scenario("tls13-ecdsa-allowed", "tls13.example.test", "tls13-ecdsa",
			"TLS 1.3 minimum version and ECDSA certificate", OutcomeAllowed),
		scenario("cipher-not-allowed", "rsa.example.test", "tls12-rsa-aes256",
			"client offers a suite outside the domain allowlist", OutcomePolicyRejected),
		scenario("version-below-minimum", "tls13.example.test", "tls12-rsa",
			"TLS 1.2 client cannot meet a TLS 1.3 minimum", OutcomePolicyRejected),
		scenario("cert-type-rejected", "ecdsa.example.test", "rsa-cert-only",
			"RSA-only client conflicts with an ECDSA-only domain", OutcomePolicyRejected),
		scenario("legacy-client-unsupported", "rsa.example.test", "legacy-tls10",
			"TLS 1.0 client is below the gateway baseline", OutcomeClientUnsupported),
		scenario("unknown-ca", "rsa.example.test", "untrusted-ca",
			"client does not trust the local CA", OutcomeCertificateError),
		scenario("wrong-hostname", "wronghost.example.test", "tls12-rsa",
			"server certificate SAN does not match SNI", OutcomeCertificateError),
		scenario("expired-certificate", "expired.example.test", "tls12-rsa",
			"server certificate is expired", OutcomeCertificateError),
	}
	for i := range scenarios {
		switch scenarios[i].Name {
		case "modern-to-ecdsa":
			scenarios[i].ExpectedVersion = tls.VersionTLS13
			scenarios[i].ExpectedCertType = CertificateECDSA
		case "tls12-rsa-allowed":
			scenarios[i].ExpectedVersion = tls.VersionTLS12
			scenarios[i].ExpectedCipher = tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
			scenarios[i].ExpectedCertType = CertificateRSA
		case "tls12-ecdsa-dual":
			scenarios[i].ExpectedVersion = tls.VersionTLS12
			scenarios[i].ExpectedCipher = tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
			scenarios[i].ExpectedCertType = CertificateECDSA
		case "tls12-rsa-dual":
			scenarios[i].ExpectedVersion = tls.VersionTLS12
			scenarios[i].ExpectedCipher = tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
			scenarios[i].ExpectedCertType = CertificateRSA
		case "tls13-ecdsa-allowed":
			scenarios[i].ExpectedVersion = tls.VersionTLS13
			scenarios[i].ExpectedCertType = CertificateECDSA
		}
	}
	return scenarios, nil
}

func x509EmptyPool() *x509.CertPool {
	return x509.NewCertPool()
}
