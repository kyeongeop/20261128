package renewal_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"local/tlsgateway/internal/config"
	"local/tlsgateway/internal/demo"
	"local/tlsgateway/internal/inventory"
	"local/tlsgateway/internal/pki"
	"local/tlsgateway/internal/preview"
	"local/tlsgateway/internal/renewal"
)

func TestRenewRequiresPreview(t *testing.T) {
	cfg := loadDemoConfig(t)
	_, err := renewal.NewManager(cfg).Renew(context.Background(), "")
	if !errors.Is(err, renewal.ErrPreviewRequired) {
		t.Fatalf("expected ErrPreviewRequired, got %v", err)
	}
}

func TestFailedPreviewBlocksRenew(t *testing.T) {
	cfg := loadDemoConfig(t)
	for i := range cfg.Clients {
		if cfg.Clients[i].ID == "pinned-robot" {
			cfg.Clients[i].Optional = false
		}
	}
	result, err := preview.NewEngine(cfg).Run(context.Background(), "")
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	if result.Passed {
		t.Fatal("test setup expected a failed preview")
	}
	_, err = renewal.NewManager(cfg).Renew(context.Background(), "")
	if !errors.Is(err, renewal.ErrPreviewRequired) {
		t.Fatalf("expected ErrPreviewRequired, got %v", err)
	}
}

func TestChangedInputsMakePreviewStale(t *testing.T) {
	cfg := loadDemoConfig(t)
	if _, err := preview.NewEngine(cfg).Run(context.Background(), ""); err != nil {
		t.Fatalf("preview: %v", err)
	}
	keyPath := cfg.Resolve(cfg.Certificates[0].KeyFile)
	raw, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, append(raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = renewal.NewManager(cfg).Renew(context.Background(), "")
	if !errors.Is(err, renewal.ErrPreviewStale) {
		t.Fatalf("expected ErrPreviewStale, got %v", err)
	}
}

func TestRenewAfterPassingPreview(t *testing.T) {
	cfg := loadDemoConfig(t)
	previewResult, err := preview.NewEngine(cfg).Run(context.Background(), "")
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	if !previewResult.Passed {
		t.Fatalf("preview did not pass: %v", previewResult.BlockingFailures)
	}
	oldChain, err := pki.LoadChain(cfg.Resolve(cfg.Certificates[0].CertFile))
	if err != nil {
		t.Fatal(err)
	}

	result, err := renewal.NewManager(cfg).Renew(context.Background(), "")
	if err != nil {
		t.Fatalf("renew: %v", err)
	}
	if result.PreviewResultID != previewResult.ResultID {
		t.Fatalf("renew used preview %s, want %s", result.PreviewResultID, previewResult.ResultID)
	}
	newChain, err := pki.LoadChain(cfg.Resolve(cfg.Certificates[0].CertFile))
	if err != nil {
		t.Fatalf("load renewed chain: %v", err)
	}
	if newChain.Leaf.SerialNumber.Cmp(oldChain.Leaf.SerialNumber) == 0 {
		t.Fatal("renewal did not change the certificate serial")
	}
	if len(newChain.Certs) != 2 {
		t.Fatalf("expected leaf plus intermediate, got %d certificates", len(newChain.Certs))
	}
	if err := newChain.Leaf.CheckSignatureFrom(newChain.Certs[1]); err != nil {
		t.Fatalf("new leaf is not signed by the configured issuer: %v", err)
	}
	key, err := pki.LoadSigner(cfg.Resolve(cfg.Certificates[0].KeyFile))
	if err != nil {
		t.Fatalf("load renewed key: %v", err)
	}
	pubDER, err := x509MarshalPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pubDER, newChain.Leaf.RawSubjectPublicKeyInfo) {
		t.Fatal("renewed key does not match the renewed certificate")
	}
	if !newChain.Leaf.NotAfter.After(oldChain.Leaf.NotAfter) {
		t.Fatalf("renewed expiry %s is not after old expiry %s", newChain.Leaf.NotAfter, oldChain.Leaf.NotAfter)
	}

	if _, err := renewal.NewManager(cfg).Renew(context.Background(), ""); !errors.Is(err, renewal.ErrNotDue) &&
		!errors.Is(err, inventory.ErrNoRenewalDue) {
		t.Fatalf("expected no due certificate after renewal, got %v", err)
	}
	matches, err := filepath.Glob(filepath.Join(filepath.Dir(cfg.Resolve(cfg.Certificates[0].CertFile)), ".*.tmp-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 0 {
		t.Fatalf("temporary files left behind: %v", matches)
	}
}

func TestRenewBlockedWhenCertificateIsNotDue(t *testing.T) {
	cfg := loadDemoConfig(t)
	if _, err := preview.NewEngine(cfg).Run(context.Background(), "admin"); err != nil {
		t.Fatalf("preview admin: %v", err)
	}
	_, err := renewal.NewManager(cfg).Renew(context.Background(), "admin")
	if !errors.Is(err, renewal.ErrNotDue) {
		t.Fatalf("expected ErrNotDue, got %v", err)
	}
}

func loadDemoConfig(t *testing.T) *config.Config {
	t.Helper()
	dir := t.TempDir()
	if err := demo.Init(dir, false); err != nil {
		t.Fatalf("init demo: %v", err)
	}
	cfg, err := config.Load(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	return cfg
}

func x509MarshalPublicKey(key crypto.Signer) ([]byte, error) {
	return x509.MarshalPKIXPublicKey(key.Public())
}
