// Package certver identifies, validates, and archives TLS certificate
// versions used by gateway nodes.
package certver

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// Snapshot is the comparable, node-local view of an active certificate.
// Version is derived from the complete chain so a chain-only change also
// creates a new version.
type Snapshot struct {
	Version     string    `json:"version"`
	LeafDigest  string    `json:"leaf_digest"`
	ChainDigest string    `json:"chain_digest"`
	Subject     string    `json:"subject"`
	DNSNames    []string  `json:"dns_names,omitempty"`
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
	EffectiveAt time.Time `json:"effective_at"`
}

// Version is a parsed certificate chain and its private key.
type Version struct {
	Snapshot
	Certificate tls.Certificate
	CertPEM     []byte
	KeyPEM      []byte
	chain       []*x509.Certificate
}

// Parse validates a PEM certificate/key pair and computes stable digests.
// The certificate must be valid at now.
func Parse(certPEM, keyPEM []byte, now time.Time) (*Version, error) {
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("parse certificate/key pair: %w", err)
	}
	if len(pair.Certificate) == 0 {
		return nil, errors.New("certificate chain is empty")
	}

	chain := make([]*x509.Certificate, 0, len(pair.Certificate))
	for i, der := range pair.Certificate {
		parsed, parseErr := x509.ParseCertificate(der)
		if parseErr != nil {
			return nil, fmt.Errorf("parse certificate %d: %w", i, parseErr)
		}
		chain = append(chain, parsed)
	}
	leaf := chain[0]
	pair.Leaf = leaf

	v := &Version{
		Certificate: pair,
		CertPEM:     append([]byte(nil), certPEM...),
		KeyPEM:      append([]byte(nil), keyPEM...),
		chain:       chain,
	}
	v.LeafDigest = digestDER(leaf.Raw)
	v.ChainDigest = digestChain(pair.Certificate)
	v.Version = "sha256:" + v.ChainDigest
	v.Subject = leaf.Subject.String()
	v.DNSNames = append([]string(nil), leaf.DNSNames...)
	v.NotBefore = leaf.NotBefore.UTC()
	v.NotAfter = leaf.NotAfter.UTC()
	v.EffectiveAt = now.UTC()

	if err := v.ValidAt(now); err != nil {
		return nil, err
	}
	return v, nil
}

// ValidAt checks the leaf validity window and every chain certificate.
func (v *Version) ValidAt(now time.Time) error {
	if v == nil || len(v.chain) == 0 {
		return errors.New("certificate version is empty")
	}
	if now.Before(v.NotBefore) {
		return fmt.Errorf("certificate is not valid before %s", v.NotBefore.Format(time.RFC3339))
	}
	if !now.Before(v.NotAfter) {
		return fmt.Errorf("certificate expired at %s", v.NotAfter.Format(time.RFC3339))
	}
	for i, cert := range v.chain {
		if now.Before(cert.NotBefore) {
			return fmt.Errorf("certificate %d is not valid before %s", i, cert.NotBefore.Format(time.RFC3339))
		}
		if !now.Before(cert.NotAfter) {
			return fmt.Errorf("certificate %d expired at %s", i, cert.NotAfter.Format(time.RFC3339))
		}
	}
	return nil
}

// Copy returns a detached snapshot suitable for a status report.
func (v *Version) Copy() Snapshot {
	if v == nil {
		return Snapshot{}
	}
	out := v.Snapshot
	out.DNSNames = append([]string(nil), v.DNSNames...)
	return out
}

func digestDER(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

func digestChain(chain [][]byte) string {
	h := sha256.New()
	var length [8]byte
	for _, der := range chain {
		binary.BigEndian.PutUint64(length[:], uint64(len(der)))
		_, _ = h.Write(length[:])
		_, _ = h.Write(der)
	}
	return hex.EncodeToString(h.Sum(nil))
}
