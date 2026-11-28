package gateway

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strings"
)

// GatewayOptions configures the local TLS gateway.
type GatewayOptions struct {
	MinVersion uint16
	MaxVersion uint16
	NextProtos []string
}

// Gateway is an SNI-aware TLS policy enforcement point.
type Gateway struct {
	matrix     *Matrix
	certs      *CertificateStore
	minVersion uint16
	maxVersion uint16
	nextProtos []string
	baseConfig *tls.Config
}

// Negotiation describes the policy-selected handshake parameters.
type Negotiation struct {
	Domain          string
	Policy          DomainPolicy
	Version         uint16
	CipherSuite     uint16
	CertificateType CertificateType
}

func (n Negotiation) String() string {
	return fmt.Sprintf("%s: %s/%s/%s", n.Domain, VersionName(n.Version),
		CipherSuiteName(n.CipherSuite), n.CertificateType)
}

// NewGateway validates the matrix and certificate store and builds a local TLS
// gateway. TLS 1.3 cipher-suite allowlists are limited by crypto/tls: if a
// policy opts into TLS 1.3 it must allow all three standard TLS 1.3 suites.
func NewGateway(matrix *Matrix, certs *CertificateStore, options GatewayOptions) (*Gateway, error) {
	if matrix == nil {
		return nil, fmt.Errorf("policy matrix is required")
	}
	if certs == nil {
		return nil, fmt.Errorf("certificate store is required")
	}
	if err := matrix.Validate(); err != nil {
		return nil, err
	}
	if matrix.Default != nil {
		if err := validateTLS13Allowlist(*matrix.Default); err != nil {
			return nil, fmt.Errorf("default policy: %w", err)
		}
	}
	minVersion := options.MinVersion
	if minVersion == 0 {
		minVersion = DefaultMinVersion
	}
	maxVersion := options.MaxVersion
	if maxVersion == 0 {
		maxVersion = DefaultMaxVersion
	}
	if minVersion < tls.VersionTLS10 || maxVersion > tls.VersionTLS13 || minVersion > maxVersion {
		return nil, fmt.Errorf("invalid gateway TLS range %s-%s",
			VersionName(minVersion), VersionName(maxVersion))
	}

	gateway := &Gateway{
		matrix:     matrix,
		certs:      certs,
		minVersion: minVersion,
		maxVersion: maxVersion,
		nextProtos: append([]string(nil), options.NextProtos...),
	}
	for _, domain := range matrix.DomainsSorted() {
		policy := matrix.Domains[domain]
		if err := validatePolicyAgainstStore(domain, policy, certs); err != nil {
			return nil, err
		}
	}
	gateway.baseConfig = &tls.Config{
		MinVersion:             minVersion,
		MaxVersion:             maxVersion,
		NextProtos:             append([]string(nil), options.NextProtos...),
		SessionTicketsDisabled: true,
		GetConfigForClient:     gateway.GetConfigForClient,
	}
	return gateway, nil
}

// TLSConfig returns the base crypto/tls configuration wired to the policy
// matrix. Each connection is re-evaluated from its ClientHello.
func (g *Gateway) TLSConfig() *tls.Config {
	return g.baseConfig.Clone()
}

// MinVersion and MaxVersion expose the gateway-wide protocol bounds.
func (g *Gateway) MinVersion() uint16 { return g.minVersion }
func (g *Gateway) MaxVersion() uint16 { return g.maxVersion }

// GetConfigForClient implements tls.Config.GetConfigForClient. Returning a
// CompatibilityError aborts the handshake with a matrix outcome.
func (g *Gateway) GetConfigForClient(hello *tls.ClientHelloInfo) (*tls.Config, error) {
	negotiation, certificate, err := g.negotiateHello(hello)
	if err != nil {
		return nil, err
	}
	config := &tls.Config{
		MinVersion:             negotiation.Version,
		MaxVersion:             negotiation.Version,
		Certificates:           []tls.Certificate{certificate},
		NextProtos:             append([]string(nil), g.nextProtos...),
		SessionTicketsDisabled: true,
	}
	if negotiation.Version <= tls.VersionTLS12 {
		config.CipherSuites = []uint16{negotiation.CipherSuite}
	}
	return config, nil
}

// Negotiate evaluates a ClientHello against the local matrix without starting
// a handshake.
func (g *Gateway) Negotiate(hello *tls.ClientHelloInfo) (Negotiation, error) {
	negotiation, _, err := g.negotiateHello(hello)
	return negotiation, err
}

func (g *Gateway) negotiateHello(hello *tls.ClientHelloInfo) (Negotiation, tls.Certificate, error) {
	if hello == nil {
		return Negotiation{}, tls.Certificate{},
			NewCompatibilityError(OutcomePolicyRejected, "missing ClientHello", nil)
	}
	domain := normalizeDomain(hello.ServerName)
	policy, ok := g.matrix.Lookup(domain)
	if !ok {
		return Negotiation{}, tls.Certificate{}, NewCompatibilityError(
			OutcomePolicyRejected,
			fmt.Sprintf("SNI %q is not present in the policy matrix", hello.ServerName), nil)
	}
	clientMin, clientMax := helloVersionRange(hello)
	if clientMax < g.minVersion || clientMin > g.maxVersion {
		return Negotiation{}, tls.Certificate{}, NewCompatibilityError(
			OutcomeClientUnsupported,
			fmt.Sprintf("client TLS range %s-%s is outside gateway range %s-%s",
				VersionName(clientMin), VersionName(clientMax),
				VersionName(g.minVersion), VersionName(g.maxVersion)), nil)
	}
	policyMin, policyMax := policy.EffectiveVersions()
	highest := minVersion(policyMax, clientMax, g.maxVersion)
	lowest := maxVersion(policyMin, clientMin, g.minVersion)
	if highest < lowest {
		return Negotiation{}, tls.Certificate{}, NewCompatibilityError(
			OutcomePolicyRejected,
			fmt.Sprintf("no shared TLS version: client %s-%s, policy %s-%s",
				VersionName(clientMin), VersionName(clientMax),
				VersionName(policyMin), VersionName(policyMax)), nil)
	}
	caps := ClientCapabilities{
		MinVersion:       clientMin,
		MaxVersion:       clientMax,
		CipherSuites:     append([]uint16(nil), hello.CipherSuites...),
		CertificateTypes: CertificateTypesFromSignatureSchemes(hello.SignatureSchemes),
	}
	version, suite, suiteOK := selectVersionAndSuite(policy, caps, highest, lowest)
	if !suiteOK {
		return Negotiation{}, tls.Certificate{}, NewCompatibilityError(
			OutcomePolicyRejected,
			fmt.Sprintf("no common cipher suite for TLS %s (policy=%v, client=%v)",
				VersionName(highest), suiteNames(policy.EffectiveCipherSuites()),
				suiteNames(hello.CipherSuites)), nil)
	}
	if len(hello.SignatureSchemes) > 0 && len(caps.CertificateTypes) == 0 {
		return Negotiation{}, tls.Certificate{}, NewCompatibilityError(
			OutcomePolicyRejected, "client offered no supported certificate signature scheme", nil)
	}
	allowedTypes := policy.CertificateTypes
	clientTypes := caps.CertificateTypes
	if required := certificateTypeForSuite(suite); required != "" {
		allowedTypes = filterCertificateTypes(allowedTypes, required)
		clientTypes = filterCertificateTypes(clientTypes, required)
	}
	certificate, certType, err := g.certs.Select(domain, allowedTypes, clientTypes)
	if err != nil {
		return Negotiation{}, tls.Certificate{}, NewCompatibilityError(
			OutcomePolicyRejected, "certificate type is not allowed by policy and client", err)
	}
	return Negotiation{
		Domain:          domain,
		Policy:          policy,
		Version:         version,
		CipherSuite:     suite,
		CertificateType: certType,
	}, certificate, nil
}

func helloVersionRange(hello *tls.ClientHelloInfo) (uint16, uint16) {
	versions := hello.SupportedVersions
	if len(versions) == 0 {
		return tls.VersionTLS10, tls.VersionTLS12
	}
	lowest, highest := versions[0], versions[0]
	for _, version := range versions[1:] {
		if version < lowest {
			lowest = version
		}
		if version > highest {
			highest = version
		}
	}
	return lowest, highest
}

func validatePolicyAgainstStore(domain string, policy DomainPolicy, certs *CertificateStore) error {
	if err := validateTLS13Allowlist(policy); err != nil {
		return fmt.Errorf("domain %q: %w", domain, err)
	}
	stored := certs.Types(domain)
	if len(stored) == 0 {
		return fmt.Errorf("domain %q: no local certificate configured", domain)
	}
	if len(policy.CertificateTypes) == 0 {
		return nil
	}
	allowed := toTypeSet(policy.CertificateTypes)
	for _, certType := range stored {
		if allowed[certType] {
			return nil
		}
	}
	return fmt.Errorf("domain %q: no stored certificate matches policy types %v (stored=%v)",
		domain, policy.CertificateTypes, stored)
}

func validateTLS13Allowlist(policy DomainPolicy) error {
	_, maxVersion := policy.EffectiveVersions()
	if maxVersion < tls.VersionTLS13 {
		return nil
	}
	allowed := 0
	for _, suite := range policy.EffectiveCipherSuites() {
		if tls13CipherSuites[suite] {
			allowed++
		}
	}
	if allowed == 0 || allowed == len(tls13CipherSuites) {
		return nil
	}
	names := make([]string, 0, len(tls13CipherSuites))
	for suite := range tls13CipherSuites {
		names = append(names, CipherSuiteName(suite))
	}
	return fmt.Errorf(
		"crypto/tls cannot restrict TLS 1.3 cipher suites; allow all of %s or cap max_version at TLS1.2",
		strings.Join(sortedStrings(names), ", "))
}

func sortedStrings(values []string) []string {
	cp := append([]string(nil), values...)
	for i := 1; i < len(cp); i++ {
		for j := i; j > 0 && cp[j] < cp[j-1]; j-- {
			cp[j], cp[j-1] = cp[j-1], cp[j]
		}
	}
	return cp
}

// Serve accepts TCP connections and performs a TLS handshake on each one.
func (g *Gateway) Serve(listener net.Listener) error {
	if listener == nil {
		return fmt.Errorf("nil listener")
	}
	for {
		connection, err := listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go func() {
			defer connection.Close()
			_, _ = g.Handshake(context.Background(), connection)
		}()
	}
}

// Handshake runs the server side of a TLS handshake on a local net.Conn.
func (g *Gateway) Handshake(ctx context.Context, connection net.Conn) (tls.ConnectionState, error) {
	if connection == nil {
		return tls.ConnectionState{}, fmt.Errorf("nil connection")
	}
	server := tls.Server(connection, g.TLSConfig())
	if err := server.HandshakeContext(ctx); err != nil {
		return tls.ConnectionState{}, err
	}
	return server.ConnectionState(), nil
}
