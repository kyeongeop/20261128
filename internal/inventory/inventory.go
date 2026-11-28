package inventory

import (
	"crypto/x509"
	"path/filepath"
	"sort"
	"time"

	"localtls/gateway/internal/certstore"
	"localtls/gateway/internal/runtime"
)

// Builder turns filesystem scan results, gateway config bindings and the
// runtime registry into inventory entries.
type Builder struct {
	Bindings map[string][]string
	Registry *runtime.Registry
	Now      time.Time
}

// Build converts scanned certificate bundles into inventory entries.
func (b Builder) Build(scanned []certstore.DiscoveredCert) []certstore.Entry {
	now := b.Now
	if now.IsZero() {
		now = time.Now()
	}

	entries := make([]certstore.Entry, 0, len(scanned))
	for _, disc := range scanned {
		entry := certstore.Entry{
			LeafPath:      disc.CertPath,
			KeyPath:       disc.KeyPath,
			ChainStatus:   disc.ChainStatus,
			ChainMessages: disc.ChainMessages,
			ParseError:    disc.ParseError,
		}

		if disc.Leaf != nil {
			entry.Leaf = disc.Leaf
			entry.Domains = leafDomains(disc.Leaf)
			entry.Issuer = certstore.IssuerName(disc.Leaf)
			entry.NotBefore = disc.Leaf.NotBefore
			entry.NotAfter = disc.Leaf.NotAfter
			entry.SerialNumber = disc.Leaf.SerialNumber.String()
			entry.Fingerprint = certstore.FingerprintCert(disc.Leaf)
		}

		entry.BoundDomains = b.boundDomains(disc.CertPath)
		entry.UsageStatus, entry.ServedFingerprint = b.usage(&entry)
		entries = append(entries, entry)
	}

	sort.Slice(entries, func(i, j int) bool {
		if entries[i].NotAfter.Equal(entries[j].NotAfter) {
			return entries[i].LeafPath < entries[j].LeafPath
		}
		return entries[i].NotAfter.Before(entries[j].NotAfter)
	})
	return entries
}

func leafDomains(leaf *x509.Certificate) []string {
	domains := make([]string, 0, len(leaf.DNSNames)+1)
	seen := map[string]bool{}
	add := func(name string) {
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		domains = append(domains, name)
	}
	for _, name := range leaf.DNSNames {
		add(name)
	}
	add(leaf.Subject.CommonName)
	return domains
}

// boundDomains resolves config bindings for a cert path, tolerating
// different relative/absolute spellings of the same file.
func (b Builder) boundDomains(certPath string) []string {
	normalized := filepath.Clean(certPath)
	for boundPath, domains := range b.Bindings {
		if filepath.Clean(boundPath) == normalized {
			copied := make([]string, len(domains))
			copy(copied, domains)
			sort.Strings(copied)
			return copied
		}
	}
	return nil
}

// usage decides the current usage status. When the runtime registry has no
// state for a bound domain the status is unknown rather than active.
func (b Builder) usage(entry *certstore.Entry) (certstore.UsageStatus, string) {
	if len(entry.BoundDomains) == 0 {
		return certstore.UsageUnused, ""
	}
	if b.Registry == nil {
		return certstore.UsageUnknown, ""
	}

	for _, domain := range entry.BoundDomains {
		served, ok := b.Registry.ServedFingerprint(domain)
		if !ok {
			return certstore.UsageUnknown, ""
		}
		if served != entry.Fingerprint {
			return certstore.UsageStale, served
		}
	}
	return certstore.UsageActive, entry.Fingerprint
}
