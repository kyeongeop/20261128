package runtime

import (
	"crypto/tls"
	"sync"
)

// Registry records the leaf certificate fingerprints that the running
// gateway is actually serving per domain. Comparing these fingerprints with
// the on-disk files detects "file replaced but config not reloaded".
type Registry struct {
	mu           sync.RWMutex
	served       map[string]string
	certificates map[string]*tls.Certificate
}

// NewRegistry creates an empty runtime registry.
func NewRegistry() *Registry {
	return &Registry{
		served:       map[string]string{},
		certificates: map[string]*tls.Certificate{},
	}
}

// SetServed records the fingerprint of the leaf currently served for domain.
func (r *Registry) SetServed(domain, fingerprint string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.served[domain] = fingerprint
}

// StoreCertificate keeps a handle to the tls.Certificate loaded for domain.
func (r *Registry) StoreCertificate(domain string, cert *tls.Certificate) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.certificates[domain] = cert
	if len(cert.Certificate) > 0 {
		r.served[domain] = fingerprintDER(cert.Certificate[0])
	}
}

// ServedFingerprint returns the leaf fingerprint currently served for the
// domain. The boolean is false when the domain was never loaded.
func (r *Registry) ServedFingerprint(domain string) (string, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	fingerprint, ok := r.served[domain]
	return fingerprint, ok
}

// Domains returns all domains the registry has runtime state for.
func (r *Registry) Domains() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	domains := make([]string, 0, len(r.served))
	for domain := range r.served {
		domains = append(domains, domain)
	}
	return domains
}
