package certstore

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"time"
)

// ChainStatus describes whether the on-disk certificate chain is complete.
type ChainStatus string

const (
	ChainComplete   ChainStatus = "complete"
	ChainIncomplete ChainStatus = "incomplete"
	ChainUnparsable ChainStatus = "unparsable"
)

// UsageStatus describes the relationship between a certificate file, the
// gateway configuration and the certificate currently served by the gateway.
type UsageStatus string

const (
	// UsageActive: referenced by config and the running gateway serves the
	// exact same leaf certificate that is stored on disk.
	UsageActive UsageStatus = "active"
	// UsageStale: referenced by config, but the running gateway still serves
	// the previous leaf certificate. The replaced file has not been reloaded.
	UsageStale UsageStatus = "stale-not-reloaded"
	// UsageUnused: the certificate file is not referenced by any gateway
	// virtual host configuration.
	UsageUnused UsageStatus = "unused"
	// UsageUnknown: referenced by config, but the gateway runtime view is
	// unavailable (for example the admin endpoint has no runtime registry).
	UsageUnknown UsageStatus = "unknown"
)

// Entry is one row of the certificate inventory.
type Entry struct {
	Domains       []string          `json:"domains"`
	Leaf          *x509.Certificate `json:"-"`
	LeafPath      string            `json:"leafPath"`
	KeyPath       string            `json:"keyPath"`
	Issuer        string            `json:"issuer"`
	NotBefore     time.Time         `json:"notBefore"`
	NotAfter      time.Time         `json:"notAfter"`
	SerialNumber  string            `json:"serialNumber"`
	Fingerprint   string            `json:"fingerprint"`
	ChainStatus   ChainStatus       `json:"chainStatus"`
	ChainMessages []string          `json:"chainMessages"`
	UsageStatus   UsageStatus       `json:"usageStatus"`
	// BoundDomains are the gateway virtual hosts whose config points at this
	// certificate file. Empty means the file is not referenced by config.
	BoundDomains []string `json:"boundDomains"`
	// ServedFingerprint is the leaf fingerprint currently served by the
	// gateway for BoundDomains, when a runtime registry is available.
	ServedFingerprint string `json:"servedFingerprint"`
	ParseError        string `json:"parseError"`
}

// Expired reports whether the leaf certificate is past NotAfter at now.
func (e Entry) Expired(now time.Time) bool {
	return now.After(e.NotAfter)
}

// ExpiresWithin reports whether the certificate expires before now+d.
// Already expired certificates are not considered to "expire within" d.
func (e Entry) ExpiresWithin(d time.Duration, now time.Time) bool {
	if e.Expired(now) {
		return false
	}
	return e.NotAfter.Before(now.Add(d)) || e.NotAfter.Equal(now.Add(d))
}

// FingerprintCert returns the colon-free lowercase SHA-256 fingerprint of
// the DER-encoded certificate, matching tls.Certificate leaf fingerprints.
func FingerprintCert(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

// FingerprintDER returns the SHA-256 fingerprint of raw DER bytes.
func FingerprintDER(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
