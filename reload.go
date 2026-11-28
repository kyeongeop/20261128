package main

import (
	"crypto"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// Reloader holds the currently active certificate and swaps it atomically
// after a new cert/key pair has been fully validated. A failed reload never
// touches the active state, so the last known-good pair keeps serving.
type Reloader struct {
	certPath string
	keyPath  string

	current atomic.Pointer[tls.Certificate]

	// mu serializes reload attempts; sums remember the last on-disk content
	// we already processed (successfully or not) to avoid busy retries.
	mu       sync.Mutex
	lastCert [sha256.Size]byte
	lastKey  [sha256.Size]byte
	hasSums  bool
}

func NewReloader(certPath, keyPath string) *Reloader {
	return &Reloader{certPath: certPath, keyPath: keyPath}
}

// GetCertificate implements tls.Config.GetCertificate.
func (r *Reloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	cert := r.current.Load()
	if cert == nil {
		return nil, errors.New("tlsrelay: no certificate loaded")
	}
	return cert, nil
}

// Current returns the active certificate, or nil if none has been loaded.
func (r *Reloader) Current() *tls.Certificate {
	return r.current.Load()
}

// Load reads and validates the pair from disk and, on success only,
// atomically makes it the active certificate.
func (r *Reloader) Load() error {
	certPEM, err := os.ReadFile(r.certPath)
	if err != nil {
		return fmt.Errorf("read cert: %w", err)
	}
	keyPEM, err := os.ReadFile(r.keyPath)
	if err != nil {
		return fmt.Errorf("read key: %w", err)
	}
	return r.loadPair(certPEM, keyPEM)
}

// loadPair validates and swaps. Any failure leaves Current() untouched.
func (r *Reloader) loadPair(certPEM, keyPEM []byte) error {
	cert, err := validatePair(certPEM, keyPEM)
	if err != nil {
		return err
	}
	r.current.Store(cert)
	return nil
}

// validatePair parses the PEM blocks, ensures the private key matches the
// leaf certificate, and rejects expired or not-yet-valid certificates.
func validatePair(certPEM, keyPEM []byte) (*tls.Certificate, error) {
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("parse key pair: %w", err)
	}
	if len(cert.Certificate) == 0 {
		return nil, errors.New("certificate chain is empty")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("parse leaf certificate: %w", err)
	}
	cert.Leaf = leaf

	signer, ok := cert.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("private key type %T is not a crypto.Signer", cert.PrivateKey)
	}
	pub, ok := signer.Public().(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !pub.Equal(leaf.PublicKey) {
		return nil, errors.New("private key does not match certificate public key")
	}

	now := time.Now()
	if now.Before(leaf.NotBefore) {
		return nil, fmt.Errorf("certificate not valid before %s", leaf.NotBefore)
	}
	if now.After(leaf.NotAfter) {
		return nil, fmt.Errorf("certificate expired at %s", leaf.NotAfter)
	}
	return &cert, nil
}
