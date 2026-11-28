package gateway

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
)

type versionValue struct {
	set   bool
	value uint16
}

func (v *versionValue) UnmarshalJSON(data []byte) error {
	data = bytes.TrimSpace(data)
	if len(data) == 0 || bytes.Equal(data, []byte("null")) {
		return nil
	}
	if data[0] == '"' {
		var name string
		if err := json.Unmarshal(data, &name); err != nil {
			return err
		}
		if name == "" {
			return nil
		}
		version, err := ParseVersion(name)
		if err != nil {
			return err
		}
		v.set, v.value = true, version
		return nil
	}
	var numeric uint64
	if err := json.Unmarshal(data, &numeric); err != nil {
		return fmt.Errorf("TLS version must be a name or registry number: %w", err)
	}
	if numeric > 0xffff {
		return fmt.Errorf("TLS version %d is out of range", numeric)
	}
	v.set, v.value = true, uint16(numeric)
	return nil
}

type rawPolicy struct {
	MinVersion              versionValue `json:"min_version"`
	MinimumVersion          versionValue `json:"minimum_version"`
	MaxVersion              versionValue `json:"max_version"`
	MaximumVersion          versionValue `json:"maximum_version"`
	AllowedCipherSuites     []string     `json:"allowed_cipher_suites"`
	CipherSuites            []string     `json:"cipher_suites"`
	AllowedCipherSuiteIDs   []uint16     `json:"allowed_cipher_suite_ids"`
	CertificateTypes        []string     `json:"certificate_types"`
	AllowedCertificateTypes []string     `json:"allowed_certificate_types"`
}

func (r rawPolicy) domainPolicy() (DomainPolicy, error) {
	var policy DomainPolicy
	switch {
	case r.MinimumVersion.set:
		policy.MinVersion = r.MinimumVersion.value
	case r.MinVersion.set:
		policy.MinVersion = r.MinVersion.value
	}
	switch {
	case r.MaximumVersion.set:
		policy.MaxVersion = r.MaximumVersion.value
	case r.MaxVersion.set:
		policy.MaxVersion = r.MaxVersion.value
	}

	suiteNames := r.AllowedCipherSuites
	if len(suiteNames) == 0 {
		suiteNames = r.CipherSuites
	}
	suites, err := ParseCipherSuites(suiteNames)
	if err != nil {
		return DomainPolicy{}, err
	}
	suites = append(suites, r.AllowedCipherSuiteIDs...)
	policy.AllowedCipherSuites = suites

	certNames := r.CertificateTypes
	if len(certNames) == 0 {
		certNames = r.AllowedCertificateTypes
	}
	for _, name := range certNames {
		certType, err := ParseCertificateType(name)
		if err != nil {
			return DomainPolicy{}, err
		}
		policy.CertificateTypes = append(policy.CertificateTypes, certType)
	}
	if err := policy.Validate(); err != nil {
		return DomainPolicy{}, err
	}
	return policy, nil
}

type rawMatrix struct {
	Schema   string               `json:"schema"`
	Default  *rawPolicy           `json:"default"`
	Fallback *rawPolicy           `json:"default_policy"`
	Domains  map[string]rawPolicy `json:"domains"`
}

// ParseMatrix loads a JSON policy matrix. Version values may be strings such
// as "TLS1.2" or numeric crypto/tls registry values. Cipher suites use their
// IANA names.
func ParseMatrix(data []byte) (*Matrix, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	var raw rawMatrix
	if err := decoder.Decode(&raw); err != nil {
		return nil, fmt.Errorf("decode policy matrix: %w", err)
	}
	if decoder.More() {
		return nil, fmt.Errorf("decode policy matrix: trailing JSON value")
	}

	matrix := NewMatrix()
	defaultPolicy := raw.Default
	if defaultPolicy == nil {
		defaultPolicy = raw.Fallback
	}
	if defaultPolicy != nil {
		policy, err := defaultPolicy.domainPolicy()
		if err != nil {
			return nil, fmt.Errorf("default policy: %w", err)
		}
		matrix.SetDefault(policy)
	}
	for domain, rawDomain := range raw.Domains {
		policy, err := rawDomain.domainPolicy()
		if err != nil {
			return nil, fmt.Errorf("domain %q: %w", domain, err)
		}
		matrix.SetDomain(domain, policy)
	}
	if err := matrix.Validate(); err != nil {
		return nil, err
	}
	return matrix, nil
}

// LoadMatrixFile reads a local JSON policy matrix.
func LoadMatrixFile(path string) (*Matrix, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy matrix %s: %w", path, err)
	}
	matrix, err := ParseMatrix(data)
	if err != nil {
		return nil, fmt.Errorf("parse policy matrix %s: %w", path, err)
	}
	return matrix, nil
}

// MarshalJSON renders the canonical policy matrix format.
func (m *Matrix) MarshalJSON() ([]byte, error) {
	type policyJSON struct {
		MinVersion          string   `json:"min_version"`
		MaxVersion          string   `json:"max_version,omitempty"`
		AllowedCipherSuites []string `json:"allowed_cipher_suites,omitempty"`
		CertificateTypes    []string `json:"certificate_types,omitempty"`
	}
	type matrixJSON struct {
		Schema  string                `json:"schema"`
		Default *policyJSON           `json:"default,omitempty"`
		Domains map[string]policyJSON `json:"domains"`
	}
	convert := func(policy DomainPolicy) policyJSON {
		minVersion, maxVersion := policy.Versions()
		out := policyJSON{
			MinVersion: VersionName(minVersion),
			MaxVersion: VersionName(maxVersion),
		}
		for _, suite := range policy.AllowedCipherSuites {
			out.AllowedCipherSuites = append(out.AllowedCipherSuites, CipherSuiteName(suite))
		}
		for _, certType := range policy.CertificateTypes {
			out.CertificateTypes = append(out.CertificateTypes, string(certType))
		}
		return out
	}
	out := matrixJSON{Schema: "tls-policy-matrix/v1", Domains: make(map[string]policyJSON)}
	if m != nil && m.Default != nil {
		converted := convert(*m.Default)
		out.Default = &converted
	}
	if m != nil {
		for domain, policy := range m.Domains {
			out.Domains[domain] = convert(policy)
		}
	}
	return json.MarshalIndent(out, "", "  ")
}
