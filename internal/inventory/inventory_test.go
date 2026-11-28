package inventory

import (
	"crypto/x509"
	"testing"
	"time"

	"localtls/gateway/internal/certstore"
	"localtls/gateway/internal/runtime"
	"localtls/gateway/internal/testcert"
)

func TestBuildUsageStatuses(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	ca, err := testcert.NewCA(now)
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}

	activeLeaf, err := ca.IssueLeaf([]string{"active.example"}, now.Add(-time.Hour),
		now.Add(30*24*time.Hour), true)
	if err != nil {
		t.Fatalf("IssueLeaf active: %v", err)
	}
	staleOld, err := ca.IssueLeaf([]string{"stale.example"}, now.Add(-time.Hour),
		now.Add(10*24*time.Hour), true)
	if err != nil {
		t.Fatalf("IssueLeaf stale old: %v", err)
	}
	staleNew, err := ca.IssueLeaf([]string{"stale.example"}, now.Add(-time.Hour),
		now.Add(40*24*time.Hour), true)
	if err != nil {
		t.Fatalf("IssueLeaf stale new: %v", err)
	}
	orphan, err := ca.IssueLeaf([]string{"orphan.example"}, now.Add(-time.Hour),
		now.Add(50*24*time.Hour), true)
	if err != nil {
		t.Fatalf("IssueLeaf orphan: %v", err)
	}

	registry := runtime.NewRegistry()
	registry.SetServed("active.example", certstore.FingerprintCert(activeLeaf.Certificate))
	// Gateway still serves the old stale certificate fingerprint.
	registry.SetServed("stale.example", certstore.FingerprintCert(staleOld.Certificate))

	scanned := []certstore.DiscoveredCert{
		{CertPath: "/certs/active.crt", Leaf: activeLeaf.Certificate,
			Chain: []*x509.Certificate{activeLeaf.Certificate}, ChainStatus: certstore.ChainComplete},
		{CertPath: "/certs/stale.crt", Leaf: staleNew.Certificate,
			Chain: []*x509.Certificate{staleNew.Certificate}, ChainStatus: certstore.ChainComplete},
		{CertPath: "/certs/orphan.crt", Leaf: orphan.Certificate,
			Chain: []*x509.Certificate{orphan.Certificate}, ChainStatus: certstore.ChainComplete},
	}

	builder := Builder{
		Bindings: map[string][]string{
			"/certs/active.crt": {"active.example"},
			"/certs/stale.crt":  {"stale.example"},
		},
		Registry: registry,
		Now:      now,
	}
	entries := builder.Build(scanned)
	if len(entries) != 3 {
		t.Fatalf("expected 3 entries, got %d", len(entries))
	}

	byPath := map[string]certstore.Entry{}
	for _, entry := range entries {
		byPath[entry.LeafPath] = entry
	}
	if byPath["/certs/active.crt"].UsageStatus != certstore.UsageActive {
		t.Fatalf("active entry status = %s", byPath["/certs/active.crt"].UsageStatus)
	}
	staleEntry := byPath["/certs/stale.crt"]
	if staleEntry.UsageStatus != certstore.UsageStale {
		t.Fatalf("stale entry status = %s, want stale-not-reloaded", staleEntry.UsageStatus)
	}
	if staleEntry.ServedFingerprint != certstore.FingerprintCert(staleOld.Certificate) {
		t.Fatalf("stale entry should remember the fingerprint the gateway still serves")
	}
	if byPath["/certs/orphan.crt"].UsageStatus != certstore.UsageUnused {
		t.Fatalf("orphan entry status = %s, want unused", byPath["/certs/orphan.crt"].UsageStatus)
	}

	// Entries are sorted by NotAfter ascending: stale(40d) ... orphan(50d)
	// active(30d) means active should come first.
	if entries[0].LeafPath != "/certs/active.crt" {
		t.Fatalf("entries should be sorted by NotAfter ascending, first = %s", entries[0].LeafPath)
	}
}

func TestFilterByExpiry(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	entry := func(after time.Time) certstore.Entry {
		return certstore.Entry{NotAfter: after}
	}
	entries := []certstore.Entry{
		entry(now.Add(-24 * time.Hour)),     // expired
		entry(now.Add(10 * 24 * time.Hour)), // expiring soon
		entry(now.Add(60 * 24 * time.Hour)), // later
	}

	filter, err := ParseFilter("", 30, false, now)
	if err != nil {
		t.Fatalf("ParseFilter: %v", err)
	}
	got := filter.Apply(entries)
	if len(got) != 1 || !got[0].NotAfter.Equal(now.Add(10*24*time.Hour)) {
		t.Fatalf("30-day window should keep only the expiring entry, got %d", len(got))
	}

	filter, _ = ParseFilter("", 30, true, now)
	got = filter.Apply(entries)
	if len(got) != 2 {
		t.Fatalf("includeExpired should also keep the expired entry, got %d", len(got))
	}

	filter, err = ParseFilter("2026-12-15", 0, true, now)
	if err != nil {
		t.Fatalf("ParseFilter date: %v", err)
	}
	got = filter.Apply(entries)
	if len(got) != 2 {
		t.Fatalf("date filter should keep expired + 10-day entries, got %d", len(got))
	}

	if _, err := ParseFilter("15-12-2026", 0, false, now); err == nil {
		t.Fatalf("bad date format should be rejected")
	}
}
