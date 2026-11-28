package renewal

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"time"

	"local/tlsgateway/internal/config"
	"local/tlsgateway/internal/inventory"
	"local/tlsgateway/internal/pki"
	"local/tlsgateway/internal/preview"
)

var (
	ErrPreviewRequired = errors.New("real renewal requires a successful dry-run")
	ErrPreviewStale    = errors.New("dry-run result is stale; run preview again")
	ErrNotDue          = errors.New("certificate is not due for renewal")
)

type Manager struct {
	Config *config.Config
	Now    func() time.Time
}

type Result struct {
	CertificateID   string    `json:"certificate_id"`
	SourceSerial    string    `json:"source_serial_number"`
	NewSerial       string    `json:"new_serial_number"`
	NotBefore       time.Time `json:"not_before"`
	NotAfter        time.Time `json:"not_after"`
	PreviewResultID string    `json:"preview_result_id"`
	InputDigest     string    `json:"input_digest"`
	CertFile        string    `json:"cert_file"`
	KeyFile         string    `json:"key_file"`
	ChainSHA256     string    `json:"chain_sha256"`
}

func NewManager(cfg *config.Config) *Manager {
	return &Manager{Config: cfg, Now: time.Now}
}

func (m *Manager) Renew(ctx context.Context, certificateID string) (*Result, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	now := m.Now()
	entry, err := inventory.Select(m.Config, certificateID, now)
	if err != nil {
		return nil, err
	}
	if now.Before(entry.Chain.Leaf.NotAfter.Add(-entry.Config.RenewBeforeDuration())) {
		return nil, fmt.Errorf("%w: %s is not inside its renewal window", ErrNotDue, entry.Config.ID)
	}

	previewResult, err := preview.LoadResult(m.Config, entry.Config.ID)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPreviewRequired, err)
	}
	if previewResult.CertificateID != entry.Config.ID {
		return nil, fmt.Errorf("%w: preview belongs to %q", ErrPreviewRequired, previewResult.CertificateID)
	}
	if !previewResult.Passed || previewResult.Status != "pass" {
		return nil, fmt.Errorf("%w: latest preview status is %q", ErrPreviewRequired, previewResult.Status)
	}
	currentDigest, err := preview.InputDigest(m.Config, entry.Config)
	if err != nil {
		return nil, err
	}
	if currentDigest != previewResult.InputDigest {
		return nil, fmt.Errorf("%w: certificate, key, issuer or client configuration changed", ErrPreviewStale)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	issued, err := issue(m.Config, entry.Config, entry.Chain.Leaf, now)
	if err != nil {
		return nil, err
	}
	certPath := m.Config.Resolve(entry.Config.CertFile)
	keyPath := m.Config.Resolve(entry.Config.KeyFile)
	if err := pki.ReplaceFiles(
		pki.File{Path: certPath, Data: issued.ChainPEM, Mode: 0o644},
		pki.File{Path: keyPath, Data: issued.KeyPEM, Mode: 0o600},
	); err != nil {
		return nil, fmt.Errorf("replace production certificate files: %w", err)
	}

	return &Result{
		CertificateID:   entry.Config.ID,
		SourceSerial:    entry.Chain.Leaf.SerialNumber.Text(16),
		NewSerial:       issued.Leaf.SerialNumber.Text(16),
		NotBefore:       issued.Leaf.NotBefore.UTC(),
		NotAfter:        issued.Leaf.NotAfter.UTC(),
		PreviewResultID: previewResult.ResultID,
		InputDigest:     currentDigest,
		CertFile:        certPath,
		KeyFile:         keyPath,
		ChainSHA256:     "sha256:" + rawSHA256(issued.ChainPEM),
	}, nil
}

type issuedCertificate struct {
	Leaf     *x509.Certificate
	ChainPEM []byte
	KeyPEM   []byte
}

func issue(cfg *config.Config, rec *config.Certificate, source *x509.Certificate, now time.Time) (*issuedCertificate, error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               source.Subject,
		NotBefore:             now.UTC().Add(-5 * time.Minute).Truncate(time.Second),
		NotAfter:              now.UTC().Add(rec.ValidityDuration()).Truncate(time.Second),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              append([]string(nil), source.DNSNames...),
		IPAddresses:           append([]net.IP(nil), source.IPAddresses...),
		EmailAddresses:        append([]string(nil), source.EmailAddresses...),
		URIs:                  append([]*url.URL(nil), source.URIs...),
	}

	parent := template
	var signer crypto.Signer = key
	var issuerChain []*x509.Certificate
	if rec.Issuer != nil {
		issuer, err := pki.LoadChain(cfg.Resolve(rec.Issuer.CertFile))
		if err != nil {
			return nil, err
		}
		issuerKey, err := pki.LoadSigner(cfg.Resolve(rec.Issuer.KeyFile))
		if err != nil {
			return nil, err
		}
		parent = issuer.Leaf
		signer = issuerKey
		issuerChain = append(issuerChain, issuer.Certs...)
		if rec.Issuer.ChainFile != "" {
			raw, err := os.ReadFile(cfg.Resolve(rec.Issuer.ChainFile))
			if err != nil {
				return nil, fmt.Errorf("read issuer chain: %w", err)
			}
			extra, err := pki.ParseChain(raw)
			if err != nil {
				return nil, fmt.Errorf("parse issuer chain: %w", err)
			}
			issuerChain = append(issuerChain, extra.Certs...)
		}
	}

	der, err := x509.CreateCertificate(rand.Reader, template, parent, pub, signer)
	if err != nil {
		return nil, fmt.Errorf("issue certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	certs := []*x509.Certificate{leaf}
	certs = append(certs, servedIssuerCerts(issuerChain)...)
	keyPEM, err := pki.MarshalSigner(key)
	if err != nil {
		return nil, err
	}
	return &issuedCertificate{
		Leaf:     leaf,
		ChainPEM: pki.EncodeCertificates(certs),
		KeyPEM:   keyPEM,
	}, nil
}

func servedIssuerCerts(certs []*x509.Certificate) []*x509.Certificate {
	seen := make(map[string]struct{}, len(certs))
	out := make([]*x509.Certificate, 0, len(certs))
	for _, cert := range certs {
		key := string(cert.Raw)
		if _, ok := seen[key]; ok {
			continue
		}
		if cert.CheckSignatureFrom(cert) == nil {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, cert)
	}
	return out
}

func rawSHA256(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (r *Result) Summary() string {
	if r == nil {
		return "<nil>"
	}
	return fmt.Sprintf("%s renewed: serial %s -> %s, expires %s",
		r.CertificateID,
		shortSerial(r.SourceSerial),
		shortSerial(r.NewSerial),
		r.NotAfter.Format(time.RFC3339),
	)
}

func shortSerial(serial string) string {
	if len(serial) <= 16 {
		return serial
	}
	return "..." + serial[len(serial)-16:]
}
