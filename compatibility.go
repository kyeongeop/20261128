package gateway

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
)

// Outcome is the classification produced by the compatibility matrix.
type Outcome string

const (
	OutcomeAllowed           Outcome = "allowed"
	OutcomePolicyRejected    Outcome = "policy_rejected"
	OutcomeClientUnsupported Outcome = "client_unsupported"
	OutcomeCertificateError  Outcome = "certificate_error"
)

// CompatibilityError marks an error with a matrix outcome.
type CompatibilityError struct {
	Outcome Outcome
	Reason  string
	Err     error
}

func (e *CompatibilityError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("%s: %s: %v", e.Outcome, e.Reason, e.Err)
	}
	return fmt.Sprintf("%s: %s", e.Outcome, e.Reason)
}

func (e *CompatibilityError) Unwrap() error { return e.Err }

// NewCompatibilityError constructs a classified negotiation error.
func NewCompatibilityError(outcome Outcome, reason string, err error) error {
	return &CompatibilityError{Outcome: outcome, Reason: reason, Err: err}
}

// OutcomeFromError extracts the first classified outcome in an error chain.
func OutcomeFromError(err error) (Outcome, bool) {
	var compatibilityErr *CompatibilityError
	if errors.As(err, &compatibilityErr) {
		return compatibilityErr.Outcome, true
	}
	return "", false
}

// ClientCapabilities describes what one built-in client can negotiate.
type ClientCapabilities struct {
	MinVersion       uint16
	MaxVersion       uint16
	CipherSuites     []uint16
	CertificateTypes []CertificateType
}

// Decision is a preflight negotiation result for one domain/client pair.
type Decision struct {
	Outcome         Outcome
	Reason          string
	Version         uint16
	CipherSuite     uint16
	CertificateType CertificateType
}

func (d Decision) Allowed() bool { return d.Outcome == OutcomeAllowed }

// Evaluate computes the expected result without opening a socket. It applies
// the same policy checks as the gateway: protocol range, cipher allowlist, and
// certificate family. Certificate trust is verified during the live handshake.
func (m *Matrix) Evaluate(domain string, client ClientCapabilities, gatewayMin, gatewayMax uint16) Decision {
	policy, ok := m.Lookup(domain)
	if !ok {
		return Decision{Outcome: OutcomePolicyRejected, Reason: "domain is not present in the policy matrix"}
	}
	if gatewayMin == 0 {
		gatewayMin = DefaultMinVersion
	}
	if gatewayMax == 0 {
		gatewayMax = DefaultMaxVersion
	}
	clientMin, clientMax := clientMinMax(client)
	policyMin, policyMax := policy.EffectiveVersions()

	if clientMax < gatewayMin || clientMin > gatewayMax {
		return Decision{
			Outcome: OutcomeClientUnsupported,
			Reason: fmt.Sprintf("client TLS range %s-%s is outside gateway range %s-%s",
				VersionName(clientMin), VersionName(clientMax),
				VersionName(gatewayMin), VersionName(gatewayMax)),
		}
	}
	highest := minVersion(policyMax, clientMax, gatewayMax)
	lowest := maxVersion(policyMin, clientMin, gatewayMin)
	if highest < lowest {
		return Decision{
			Outcome: OutcomePolicyRejected,
			Reason: fmt.Sprintf("no shared TLS version: client %s-%s, policy %s-%s",
				VersionName(clientMin), VersionName(clientMax),
				VersionName(policyMin), VersionName(policyMax)),
		}
	}

	version, suite, ok := selectVersionAndSuite(policy, client, highest, lowest)
	if !ok {
		return Decision{
			Outcome: OutcomePolicyRejected,
			Reason: fmt.Sprintf("no common cipher suite for TLS %s (policy=%v, client=%v)",
				VersionName(highest), suiteNames(policy.EffectiveCipherSuites()), suiteNames(client.CipherSuites)),
		}
	}
	policyCertTypes := policy.CertificateTypes
	clientCertTypes := client.CertificateTypes
	if required := certificateTypeForSuite(suite); required != "" {
		policyCertTypes = filterCertificateTypes(policyCertTypes, required)
		clientCertTypes = filterCertificateTypes(clientCertTypes, required)
	}
	certType, ok := selectCertificateType(policyCertTypes, clientCertTypes)
	if !ok {
		return Decision{
			Outcome: OutcomePolicyRejected,
			Reason: fmt.Sprintf("no compatible certificate type (policy=%v, client=%v)",
				policyCertTypes, clientCertTypes),
		}
	}
	return Decision{
		Outcome:         OutcomeAllowed,
		Reason:          "policy and client capabilities intersect",
		Version:         version,
		CipherSuite:     suite,
		CertificateType: certType,
	}
}

func selectVersionAndSuite(policy DomainPolicy, client ClientCapabilities, highest, lowest uint16) (uint16, uint16, bool) {
	policySuites := policy.EffectiveCipherSuites()
	clientSuites := client.CipherSuites
	if len(clientSuites) == 0 {
		for _, suite := range tls.CipherSuites() {
			clientSuites = append(clientSuites, suite.ID)
		}
	}
	for version := highest; version >= lowest && version >= tls.VersionTLS10; version-- {
		if version < tls.VersionTLS12 && lowest > version {
			break
		}
		for _, policySuite := range policySuites {
			if !cipherSuiteUsableAtVersion(policySuite, version) {
				continue
			}
			if required := certificateTypeForSuite(policySuite); required != "" &&
				!certificateTypeAllowed(policy.CertificateTypes, required) {
				continue
			}
			for _, clientSuite := range clientSuites {
				if policySuite == clientSuite {
					if required := certificateTypeForSuite(policySuite); required != "" &&
						!certificateTypeAllowed(client.CertificateTypes, required) {
						continue
					}
					return version, policySuite, true
				}
			}
			if version == tls.VersionTLS13 && tls13CipherSuites[policySuite] && !clientHasExplicitTLS13(clientSuites) {
				if required := certificateTypeForSuite(policySuite); required != "" &&
					!certificateTypeAllowed(client.CertificateTypes, required) {
					continue
				}
				return version, policySuite, true
			}
		}
		if version == tls.VersionTLS10 {
			break
		}
	}
	return 0, 0, false
}

func certificateTypeForSuite(suite uint16) CertificateType {
	if tls13CipherSuites[suite] {
		return ""
	}
	name := CipherSuiteName(suite)
	switch {
	case strings.Contains(name, "ECDSA"):
		return CertificateECDSA
	case strings.Contains(name, "RSA"):
		return CertificateRSA
	default:
		return ""
	}
}

func certificateTypeAllowed(types []CertificateType, required CertificateType) bool {
	if len(types) == 0 {
		return true
	}
	for _, certType := range types {
		if certType == required {
			return true
		}
	}
	return false
}

func filterCertificateTypes(types []CertificateType, required CertificateType) []CertificateType {
	if len(types) == 0 {
		return []CertificateType{required}
	}
	filtered := make([]CertificateType, 0, len(types))
	for _, certType := range types {
		if certType == required {
			filtered = append(filtered, certType)
		}
	}
	return filtered
}

func cipherSuiteUsableAtVersion(suite, version uint16) bool {
	if version < cipherSuiteMinVersion(suite) {
		return false
	}
	if tls13CipherSuites[suite] {
		return version == tls.VersionTLS13
	}
	return version <= tls.VersionTLS12
}

func clientHasExplicitTLS13(suites []uint16) bool {
	for _, suite := range suites {
		if tls13CipherSuites[suite] {
			return true
		}
	}
	return false
}

func selectCertificateType(policyTypes, clientTypes []CertificateType) (CertificateType, bool) {
	if len(policyTypes) == 0 && len(clientTypes) == 0 {
		return "", true
	}
	if len(policyTypes) == 0 {
		return clientTypes[0], true
	}
	if len(clientTypes) == 0 {
		return policyTypes[0], true
	}
	for _, policyType := range policyTypes {
		for _, clientType := range clientTypes {
			if policyType == clientType {
				return policyType, true
			}
		}
	}
	return "", false
}

func clientMinMax(client ClientCapabilities) (uint16, uint16) {
	minVersion := client.MinVersion
	if minVersion == 0 {
		minVersion = tls.VersionTLS12
	}
	maxVersion := client.MaxVersion
	if maxVersion == 0 {
		maxVersion = DefaultMaxVersion
	}
	return minVersion, maxVersion
}

func minVersion(versions ...uint16) uint16 {
	result := versions[0]
	for _, version := range versions[1:] {
		if version < result {
			result = version
		}
	}
	return result
}

func maxVersion(versions ...uint16) uint16 {
	result := versions[0]
	for _, version := range versions[1:] {
		if version > result {
			result = version
		}
	}
	return result
}

func suiteNames(suites []uint16) []string {
	names := make([]string, 0, len(suites))
	for _, suite := range suites {
		names = append(names, CipherSuiteName(suite))
	}
	return names
}

// ClassifyClientError maps crypto/tls and crypto/x509 verification failures to
// the matrix's certificate-error outcome.
func ClassifyClientError(err error, fallback Outcome) Outcome {
	if err == nil {
		return OutcomeAllowed
	}
	if outcome, ok := OutcomeFromError(err); ok {
		return outcome
	}
	var verificationErr *tls.CertificateVerificationError
	if errors.As(err, &verificationErr) {
		return OutcomeCertificateError
	}
	var unknownAuthority x509.UnknownAuthorityError
	if errors.As(err, &unknownAuthority) {
		return OutcomeCertificateError
	}
	var hostnameErr x509.HostnameError
	if errors.As(err, &hostnameErr) {
		return OutcomeCertificateError
	}
	var invalidErr x509.CertificateInvalidError
	if errors.As(err, &invalidErr) {
		return OutcomeCertificateError
	}
	text := strings.ToLower(err.Error())
	if strings.Contains(text, "x509:") ||
		strings.Contains(text, "failed to verify certificate") ||
		strings.Contains(text, "bad certificate") ||
		strings.Contains(text, "unknown authority") {
		return OutcomeCertificateError
	}
	if fallback != "" {
		return fallback
	}
	return OutcomePolicyRejected
}
