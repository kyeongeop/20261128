package certstore

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"localtls/gateway/internal/testcert"
)

func TestScannerDetectsChainIntegrityAndExpiry(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	ca, err := testcert.NewCA(now)
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}

	dir := t.TempDir()
	full, err := ca.IssueLeaf([]string{"good.example"}, now.Add(-time.Hour),
		now.Add(72*time.Hour), true)
	if err != nil {
		t.Fatalf("IssueLeaf full: %v", err)
	}
	if err := testcert.WritePair(dir, "good.crt", "good.key", full.CertPEM, full.KeyPEM); err != nil {
		t.Fatalf("WritePair: %v", err)
	}

	broken, err := ca.IssueLeaf([]string{"broken.example"}, now.Add(-time.Hour),
		now.Add(72*time.Hour), false)
	if err != nil {
		t.Fatalf("IssueLeaf broken: %v", err)
	}
	if err := testcert.WritePair(dir, "broken.crt", "broken.key", broken.CertPEM, broken.KeyPEM); err != nil {
		t.Fatalf("WritePair broken: %v", err)
	}

	// 已过期但链文件完整：链完整性与到期状态必须分开评估。
	expired, err := ca.IssueLeaf([]string{"expired.example"}, now.Add(-10*24*time.Hour),
		now.Add(-time.Hour), true)
	if err != nil {
		t.Fatalf("IssueLeaf expired: %v", err)
	}
	if err := testcert.WritePair(dir, "expired.crt", "expired.key", expired.CertPEM, expired.KeyPEM); err != nil {
		t.Fatalf("WritePair expired: %v", err)
	}

	garbage := []byte("not a certificate")
	if err := os.WriteFile(filepath.Join(dir, "garbage.pem"), garbage, 0o644); err != nil {
		t.Fatalf("write garbage: %v", err)
	}

	scanner := Scanner{Roots: []string{dir}}
	found, err := scanner.Scan()
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(found) != 4 {
		t.Fatalf("expected 4 bundles, got %d", len(found))
	}

	byPath := map[string]DiscoveredCert{}
	for _, item := range found {
		byPath[filepath.Base(item.CertPath)] = item
	}

	good := byPath["good.crt"]
	if good.ChainStatus != ChainComplete {
		t.Fatalf("good chain status = %s, messages %v", good.ChainStatus, good.ChainMessages)
	}
	if good.KeyPath == "" || good.Leaf == nil {
		t.Fatalf("good bundle missing key path or leaf")
	}
	if FingerprintCert(good.Leaf) == "" {
		t.Fatalf("fingerprint should not be empty")
	}

	brokenItem := byPath["broken.crt"]
	if brokenItem.ChainStatus != ChainIncomplete {
		t.Fatalf("broken chain status = %s, want incomplete", brokenItem.ChainStatus)
	}
	if len(brokenItem.ChainMessages) == 0 {
		t.Fatalf("broken chain should explain the missing intermediates")
	}

	garbageItem := byPath["garbage.pem"]
	if garbageItem.ChainStatus != ChainUnparsable || garbageItem.ParseError == "" {
		t.Fatalf("garbage bundle should be unparsable with an error message")
	}

	expiredItem := byPath["expired.crt"]
	if expiredItem.ChainStatus != ChainComplete {
		t.Fatalf("expired-but-complete chain status = %s, messages %v",
			expiredItem.ChainStatus, expiredItem.ChainMessages)
	}
	if !expiredItem.Leaf.NotAfter.Before(now) {
		t.Fatalf("expired fixture should have a past NotAfter")
	}
}

func TestScannerMissingRootReportsError(t *testing.T) {
	scanner := Scanner{Roots: []string{filepath.Join(t.TempDir(), "missing")}}
	_, err := scanner.Scan()
	if err == nil {
		t.Fatalf("expected an error for a missing cert root")
	}
}
