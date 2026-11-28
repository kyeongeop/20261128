package gateway

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// CertificateFile describes one local certificate/key pair in a manifest.
type CertificateFile struct {
	Domain   string          `json:"domain"`
	Type     CertificateType `json:"type,omitempty"`
	CertFile string          `json:"cert_file"`
	KeyFile  string          `json:"key_file"`
}

type certificateManifest struct {
	Certificates []CertificateFile `json:"certificates"`
}

// CertificateStore is an immutable SNI/type indexed set of local certificates.
type CertificateStore struct {
	certificates map[string]map[CertificateType]tls.Certificate
}

// NewCertificateStore builds a store from local certificate files. Relative
// paths are resolved by the caller; use LoadCertificateStore for manifests.
func NewCertificateStore(entries []CertificateFile) (*CertificateStore, error) {
	store := &CertificateStore{
		certificates: make(map[string]map[CertificateType]tls.Certificate),
	}
	for _, entry := range entries {
		certPEM, err := os.ReadFile(entry.CertFile)
		if err != nil {
			return nil, fmt.Errorf("read certificate %s: %w", entry.CertFile, err)
		}
		keyPEM, err := os.ReadFile(entry.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("read private key %s: %w", entry.KeyFile, err)
		}
		if err := store.AddPEM(entry.Domain, entry.Type, certPEM, keyPEM); err != nil {
			return nil, fmt.Errorf("load certificate for %q: %w", entry.Domain, err)
		}
	}
	return store, nil
}

// LoadCertificateStore reads a local JSON manifest and its referenced PEM
// files. Manifest-relative paths are supported.
func LoadCertificateStore(path string) (*CertificateStore, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read certificate manifest %s: %w", path, err)
	}
	var manifest certificateManifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return nil, fmt.Errorf("parse certificate manifest %s: %w", path, err)
	}
	baseDir := filepath.Dir(path)
	for i := range manifest.Certificates {
		if !filepath.IsAbs(manifest.Certificates[i].CertFile) {
			manifest.Certificates[i].CertFile = filepath.Join(baseDir, manifest.Certificates[i].CertFile)
		}
		if !filepath.IsAbs(manifest.Certificates[i].KeyFile) {
			manifest.Certificates[i].KeyFile = filepath.Join(baseDir, manifest.Certificates[i].KeyFile)
		}
	}
	return NewCertificateStore(manifest.Certificates)
}

// AddPEM adds a PEM certificate chain and private key for a domain and type.
// An empty certType is inferred from the leaf public key.
func (s *CertificateStore) AddPEM(domain string, certType CertificateType, certPEM, keyPEM []byte) error {
	certificate, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return fmt.Errorf("parse key pair: %w", err)
	}
	return s.add(domain, certType, certificate)
}

// Add adds an already parsed tls.Certificate. An empty type is inferred.
func (s *CertificateStore) Add(domain string, certType CertificateType, certificate tls.Certificate) error {
	return s.add(domain, certType, certificate)
}

func (s *CertificateStore) add(domain string, certType CertificateType, certificate tls.Certificate) error {
	if s.certificates == nil {
		s.certificates = make(map[string]map[CertificateType]tls.Certificate)
	}
	domain = normalizeDomain(domain)
	if domain == "" {
		return fmt.Errorf("certificate domain is empty")
	}
	if len(certificate.Certificate) == 0 {
		return fmt.Errorf("certificate chain is empty")
	}
	leaf := certificate.Leaf
	if leaf == nil {
		parsed, err := x509.ParseCertificate(certificate.Certificate[0])
		if err != nil {
			return fmt.Errorf("parse leaf certificate: %w", err)
		}
		leaf = parsed
		certificate.Leaf = parsed
	}
	inferred, err := CertificateTypeForPublicKey(leaf.PublicKey)
	if err != nil {
		return err
	}
	if certType == "" {
		certType = inferred
	} else if certType != inferred {
		return fmt.Errorf("declared certificate type %q does not match leaf key %q", certType, inferred)
	}
	if !knownCertificateType(certType) {
		return fmt.Errorf("unsupported certificate type %q", certType)
	}
	if s.certificates[domain] == nil {
		s.certificates[domain] = make(map[CertificateType]tls.Certificate)
	}
	if _, exists := s.certificates[domain][certType]; exists {
		return fmt.Errorf("duplicate %s certificate for domain %q", certType, domain)
	}
	s.certificates[domain][certType] = certificate
	return nil
}

// Types returns the certificate families available for a domain.
func (s *CertificateStore) Types(domain string) []CertificateType {
	certs, _ := s.lookup(domain)
	types := make([]CertificateType, 0, len(certs))
	for certType := range certs {
		types = append(types, certType)
	}
	sort.Slice(types, func(i, j int) bool { return types[i] < types[j] })
	return types
}

// Select returns the first certificate whose type is in both allowedTypes and
// clientTypes. An empty allowedTypes means any stored type; an empty
// clientTypes means the client accepts every stored type.
func (s *CertificateStore) Select(domain string, allowedTypes, clientTypes []CertificateType) (tls.Certificate, CertificateType, error) {
	certs, matchedDomain := s.lookup(domain)
	if len(certs) == 0 {
		return tls.Certificate{}, "", fmt.Errorf("no certificate configured for domain %q", domain)
	}
	allowed := toTypeSet(allowedTypes)
	client := toTypeSet(clientTypes)
	order := make([]CertificateType, 0, len(certs))
	for certType := range certs {
		order = append(order, certType)
	}
	if len(allowedTypes) > 0 {
		order = append([]CertificateType(nil), allowedTypes...)
	} else {
		sort.Slice(order, func(i, j int) bool { return order[i] < order[j] })
	}
	for _, certType := range order {
		if len(allowed) > 0 && !allowed[certType] {
			continue
		}
		if len(client) > 0 && !client[certType] {
			continue
		}
		if certificate, ok := certs[certType]; ok {
			return certificate, certType, nil
		}
	}
	return tls.Certificate{}, "", fmt.Errorf(
		"domain %q has no certificate of an allowed type (policy=%v, client=%v, stored=%v; matched=%s)",
		domain, allowedTypes, clientTypes, s.Types(domain), matchedDomain)
}

func (s *CertificateStore) lookup(domain string) (map[CertificateType]tls.Certificate, string) {
	if s == nil {
		return nil, ""
	}
	domain = normalizeDomain(domain)
	if certs, ok := s.certificates[domain]; ok {
		return certs, domain
	}
	patterns := make([]string, 0)
	for pattern := range s.certificates {
		if strings.HasPrefix(pattern, "*.") && wildcardMatches(pattern, domain) {
			patterns = append(patterns, pattern)
		}
	}
	if len(patterns) == 0 {
		return nil, ""
	}
	sort.Slice(patterns, func(i, j int) bool { return len(patterns[i]) > len(patterns[j]) })
	return s.certificates[patterns[0]], patterns[0]
}

func toTypeSet(types []CertificateType) map[CertificateType]bool {
	set := make(map[CertificateType]bool, len(types))
	for _, certType := range types {
		set[certType] = true
	}
	return set
}

// CertificateTypesFromSignatureSchemes maps a ClientHello signature scheme
// list to certificate families the client can validate. An empty input means
// no explicit restriction.
func CertificateTypesFromSignatureSchemes(schemes []tls.SignatureScheme) []CertificateType {
	if len(schemes) == 0 {
		return nil
	}
	seen := make(map[CertificateType]bool)
	for _, scheme := range schemes {
		switch {
		case isRSASignatureScheme(scheme):
			seen[CertificateRSA] = true
		case isECDSASignatureScheme(scheme):
			seen[CertificateECDSA] = true
		case scheme == tls.Ed25519:
			seen[CertificateEd25519] = true
		}
	}
	types := make([]CertificateType, 0, len(seen))
	for _, certType := range []CertificateType{CertificateRSA, CertificateECDSA, CertificateEd25519} {
		if seen[certType] {
			types = append(types, certType)
		}
	}
	return types
}

func isRSASignatureScheme(scheme tls.SignatureScheme) bool {
	switch scheme {
	case tls.PKCS1WithSHA1, tls.PKCS1WithSHA256, tls.PKCS1WithSHA384,
		tls.PKCS1WithSHA512, tls.PSSWithSHA256, tls.PSSWithSHA384,
		tls.PSSWithSHA512:
		return true
	default:
		return false
	}
}

func isECDSASignatureScheme(scheme tls.SignatureScheme) bool {
	switch scheme {
	case tls.ECDSAWithP256AndSHA256, tls.ECDSAWithP384AndSHA384,
		tls.ECDSAWithP521AndSHA512, tls.ECDSAWithSHA1:
		return true
	default:
		return false
	}
}

// ParseCertificatePEM parses the first certificate block in PEM data.
func ParseCertificatePEM(certPEM []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(bytes.TrimSpace(certPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("no CERTIFICATE PEM block")
	}
	return x509.ParseCertificate(block.Bytes)
}
