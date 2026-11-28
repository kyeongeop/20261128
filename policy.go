package gateway

import (
	"crypto/tls"
	"fmt"
	"sort"
	"strings"
)

const (
	// DefaultMinVersion is the baseline used when a policy omits min_version.
	DefaultMinVersion = tls.VersionTLS12
	// DefaultMaxVersion is the highest protocol version supported by this gateway.
	DefaultMaxVersion = tls.VersionTLS13
)

var tls13CipherSuites = map[uint16]bool{
	tls.TLS_AES_128_GCM_SHA256:       true,
	tls.TLS_AES_256_GCM_SHA384:       true,
	tls.TLS_CHACHA20_POLY1305_SHA256: true,
}

// DomainPolicy is one row in the local TLS compatibility matrix. An empty
// AllowedCipherSuites or CertificateTypes list means "use the gateway default".
type DomainPolicy struct {
	MinVersion          uint16
	MaxVersion          uint16
	AllowedCipherSuites []uint16
	CertificateTypes    []CertificateType
}

// Matrix is the local, SNI-indexed policy matrix.
type Matrix struct {
	Default *DomainPolicy
	Domains map[string]DomainPolicy
}

// NewMatrix returns an empty policy matrix.
func NewMatrix() *Matrix {
	return &Matrix{Domains: make(map[string]DomainPolicy)}
}

// SetDefault installs the fallback policy used for unknown SNI values.
func (m *Matrix) SetDefault(policy DomainPolicy) {
	copied := policy.Clone()
	m.Default = &copied
}

// SetDomain installs a normalized policy for one DNS name.
func (m *Matrix) SetDomain(domain string, policy DomainPolicy) {
	if m.Domains == nil {
		m.Domains = make(map[string]DomainPolicy)
	}
	m.Domains[normalizeDomain(domain)] = policy.Clone()
}

// Clone returns a deep copy so callers cannot mutate matrix state.
func (p DomainPolicy) Clone() DomainPolicy {
	p.AllowedCipherSuites = append([]uint16(nil), p.AllowedCipherSuites...)
	p.CertificateTypes = append([]CertificateType(nil), p.CertificateTypes...)
	return p
}

// Validate checks version ordering and enum values.
func (p DomainPolicy) Validate() error {
	minVersion, maxVersion := p.Versions()
	if minVersion < tls.VersionTLS10 || minVersion > tls.VersionTLS13 {
		return fmt.Errorf("unsupported minimum TLS version 0x%04x", minVersion)
	}
	if maxVersion < tls.VersionTLS10 || maxVersion > tls.VersionTLS13 {
		return fmt.Errorf("unsupported maximum TLS version 0x%04x", maxVersion)
	}
	if minVersion > maxVersion {
		return fmt.Errorf("minimum TLS version %s exceeds maximum %s",
			VersionName(minVersion), VersionName(maxVersion))
	}
	for _, suite := range p.AllowedCipherSuites {
		if !knownCipherSuite(suite) {
			return fmt.Errorf("unsupported cipher suite %s", CipherSuiteName(suite))
		}
	}
	for _, certType := range p.CertificateTypes {
		if !knownCertificateType(certType) {
			return fmt.Errorf("unsupported certificate type %q", certType)
		}
	}
	effectiveMin, effectiveMax := p.EffectiveVersions()
	if effectiveMin > effectiveMax {
		return fmt.Errorf("cipher-suite allowlist leaves no usable TLS version in %s-%s",
			VersionName(minVersion), VersionName(maxVersion))
	}
	return nil
}

// Versions applies defaults to an individual policy.
func (p DomainPolicy) Versions() (uint16, uint16) {
	minVersion := p.MinVersion
	if minVersion == 0 {
		minVersion = DefaultMinVersion
	}
	maxVersion := p.MaxVersion
	if maxVersion == 0 {
		maxVersion = DefaultMaxVersion
	}
	return minVersion, maxVersion
}

// EffectiveCipherSuites returns configured suites, or crypto/tls secure
// defaults when the policy leaves the allowlist empty.
func (p DomainPolicy) EffectiveCipherSuites() []uint16 {
	if len(p.AllowedCipherSuites) > 0 {
		return append([]uint16(nil), p.AllowedCipherSuites...)
	}
	suites := tls.CipherSuites()
	ids := make([]uint16, 0, len(suites))
	for _, suite := range suites {
		ids = append(ids, suite.ID)
	}
	return ids
}

// TLS12CipherSuites returns only the configured suites that crypto/tls can
// control through tls.Config.CipherSuites (TLS 1.2 and earlier).
func (p DomainPolicy) TLS12CipherSuites() []uint16 {
	suites := p.EffectiveCipherSuites()
	filtered := make([]uint16, 0, len(suites))
	for _, suite := range suites {
		if !tls13CipherSuites[suite] {
			filtered = append(filtered, suite)
		}
	}
	return filtered
}

// EffectiveVersions narrows the configured range to versions for which the
// cipher-suite allowlist has at least one usable suite.
func (p DomainPolicy) EffectiveVersions() (uint16, uint16) {
	minVersion, maxVersion := p.Versions()
	suites := p.EffectiveCipherSuites()
	if len(suites) == 0 {
		return minVersion, maxVersion
	}
	var suiteMin uint16 = tls.VersionTLS13
	var suiteMax uint16 = tls.VersionTLS10
	for _, suite := range suites {
		suiteVersion := cipherSuiteMinVersion(suite)
		if suiteVersion < suiteMin {
			suiteMin = suiteVersion
		}
		if suiteVersion > suiteMax {
			suiteMax = suiteVersion
		}
	}
	if suiteMin > minVersion {
		minVersion = suiteMin
	}
	if suiteMax < maxVersion {
		maxVersion = suiteMax
	}
	return minVersion, maxVersion
}

func cipherSuiteMinVersion(suite uint16) uint16 {
	if tls13CipherSuites[suite] {
		return tls.VersionTLS13
	}
	name := CipherSuiteName(suite)
	if strings.Contains(name, "_GCM_") || strings.Contains(name, "CHACHA20") {
		return tls.VersionTLS12
	}
	return tls.VersionTLS10
}

// AllowsTLS13 reports whether the allowlist contains a TLS 1.3 suite.
func (p DomainPolicy) AllowsTLS13() bool {
	for _, suite := range p.EffectiveCipherSuites() {
		if tls13CipherSuites[suite] {
			return true
		}
	}
	return false
}

// AllowsTLS12OrEarlier reports whether the allowlist contains a pre-TLS 1.3
// suite.
func (p DomainPolicy) AllowsTLS12OrEarlier() bool {
	for _, suite := range p.EffectiveCipherSuites() {
		if !tls13CipherSuites[suite] {
			return true
		}
	}
	return false
}

// Validate validates every row and rejects ambiguous wildcard entries.
func (m *Matrix) Validate() error {
	if m == nil {
		return fmt.Errorf("nil policy matrix")
	}
	if m.Default != nil {
		if err := m.Default.Validate(); err != nil {
			return fmt.Errorf("default policy: %w", err)
		}
	}
	domains := make([]string, 0, len(m.Domains))
	for domain := range m.Domains {
		domains = append(domains, domain)
	}
	sort.Strings(domains)
	for _, domain := range domains {
		if err := validateDomainPattern(domain); err != nil {
			return err
		}
		if err := m.Domains[domain].Validate(); err != nil {
			return fmt.Errorf("domain %q: %w", domain, err)
		}
	}
	return nil
}

// Lookup finds an exact domain, then a single-label wildcard, then the default.
func (m *Matrix) Lookup(domain string) (DomainPolicy, bool) {
	if m == nil {
		return DomainPolicy{}, false
	}
	domain = normalizeDomain(domain)
	if policy, ok := m.Domains[domain]; ok {
		return policy.Clone(), true
	}
	wildcards := make([]string, 0)
	for pattern := range m.Domains {
		if strings.HasPrefix(pattern, "*.") && wildcardMatches(pattern, domain) {
			wildcards = append(wildcards, pattern)
		}
	}
	if len(wildcards) > 0 {
		sort.Slice(wildcards, func(i, j int) bool {
			return len(wildcards[i]) > len(wildcards[j])
		})
		return m.Domains[wildcards[0]].Clone(), true
	}
	if m.Default != nil {
		return m.Default.Clone(), true
	}
	return DomainPolicy{}, false
}

// DomainsSorted returns the configured domain names in stable order.
func (m *Matrix) DomainsSorted() []string {
	if m == nil {
		return nil
	}
	domains := make([]string, 0, len(m.Domains))
	for domain := range m.Domains {
		domains = append(domains, domain)
	}
	sort.Strings(domains)
	return domains
}

func normalizeDomain(domain string) string {
	domain = strings.ToLower(strings.TrimSpace(domain))
	domain = strings.TrimSuffix(domain, ".")
	return domain
}

func validateDomainPattern(domain string) error {
	if domain == "" {
		return fmt.Errorf("empty domain in policy matrix")
	}
	if strings.Contains(domain, "*") && !strings.HasPrefix(domain, "*.") {
		return fmt.Errorf("invalid wildcard domain %q", domain)
	}
	if strings.Count(domain, "*") > 1 {
		return fmt.Errorf("invalid wildcard domain %q", domain)
	}
	return nil
}

func wildcardMatches(pattern, domain string) bool {
	suffix := strings.TrimPrefix(pattern, "*")
	if !strings.HasSuffix(domain, suffix) {
		return false
	}
	label := strings.TrimSuffix(domain, suffix)
	return label != "" && !strings.Contains(label, ".")
}

func knownCipherSuite(id uint16) bool {
	for _, suite := range tls.CipherSuites() {
		if suite.ID == id {
			return true
		}
	}
	for _, suite := range tls.InsecureCipherSuites() {
		if suite.ID == id {
			return true
		}
	}
	return false
}

func knownCertificateType(certType CertificateType) bool {
	switch certType {
	case CertificateRSA, CertificateECDSA, CertificateEd25519:
		return true
	default:
		return false
	}
}
