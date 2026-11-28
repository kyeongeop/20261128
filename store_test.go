package main

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

type testClock struct {
	mu sync.Mutex
	at time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.at
}

func (c *testClock) Set(at time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.at = at
}

func newTestStore(t *testing.T, start time.Time) (*Store, *testClock) {
	t.Helper()
	clock := &testClock{at: start}
	store, err := OpenStore(t.TempDir(), clock.Now)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	return store, clock
}

func mustFile(t *testing.T, store *Store, name, directory string) SharedFile {
	t.Helper()
	file, err := store.AddFile(name, directory, []byte("content of "+name))
	if err != nil {
		t.Fatalf("AddFile(%q): %v", name, err)
	}
	return file
}

func mustShare(t *testing.T, store *Store, fileID, owner, ttl string) Share {
	t.Helper()
	share, err := store.CreateShare(fileID, owner, ttl)
	if err != nil {
		t.Fatalf("CreateShare(%s, %s): %v", owner, ttl, err)
	}
	return share
}

func TestPreviewBatchFiltersOwnerDirectoryTimeAndStatus(t *testing.T) {
	start := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	store, clock := newTestStore(t, start)
	q1 := mustFile(t, store, "q1.xlsx", "/finance/2026/q1")
	q2 := mustFile(t, store, "q2.xlsx", "/finance/2026/q2")
	hr := mustFile(t, store, "payroll.xlsx", "/hr")

	expired := mustShare(t, store, q1.ID, "alice", "1h")
	clock.Set(start.Add(2 * time.Hour))
	activeQ1 := mustShare(t, store, q1.ID, "alice", "7d")
	clock.Set(start.Add(3 * time.Hour))
	activeQ2 := mustShare(t, store, q2.ID, "alice", "1d")
	clock.Set(start.Add(4 * time.Hour))
	mustShare(t, store, hr.ID, "bob", "7d")
	clock.Set(start.Add(5 * time.Hour))

	preview, err := store.PreviewBatch(ShareFilter{
		Owner: "alice", Directory: "/finance", Status: shareStatusActive,
	})
	if err != nil {
		t.Fatalf("PreviewBatch: %v", err)
	}
	if preview.FileCount != 2 || preview.ShareCount != 2 {
		t.Fatalf("preview counts = %d files/%d shares, want 2/2", preview.FileCount, preview.ShareCount)
	}
	if preview.ShareCount == 0 || preview.Shares[0].ID == expired.ID {
		t.Fatal("expired link must not be included in an active-link preview")
	}

	expiredPreview, err := store.PreviewBatch(ShareFilter{
		Directory: "/finance/2026", Status: shareStatusExpired,
	})
	if err != nil {
		t.Fatalf("expired PreviewBatch: %v", err)
	}
	if expiredPreview.FileCount != 1 || expiredPreview.ShareCount != 1 ||
		expiredPreview.Shares[0].ID != expired.ID {
		t.Fatalf("expired preview = %+v", expiredPreview)
	}

	from := start.Add(2*time.Hour + 30*time.Minute)
	timePreview, err := store.PreviewBatch(ShareFilter{
		Owner: "alice", Status: shareStatusActive, CreatedFrom: &from,
	})
	if err != nil {
		t.Fatalf("time PreviewBatch: %v", err)
	}
	if timePreview.ShareCount != 1 || timePreview.Shares[0].ID != activeQ2.ID {
		t.Fatalf("time filter shares = %+v, want only %s", timePreview.Shares, activeQ2.ID)
	}

	all, _ := store.ShareViews(ShareFilter{Directory: "/finance"})
	if len(all) != 3 {
		t.Fatalf("directory subtree returned %d shares, want 3", len(all))
	}
	if activeQ1.Owner != "alice" || activeQ2.Owner != "alice" {
		t.Fatal("fixture owners changed")
	}
}

func TestBatchRevokeIsAtomicPersistentAndAudited(t *testing.T) {
	start := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	clock := &testClock{at: start}
	store, err := OpenStore(dir, clock.Now)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	report := mustFile(t, store, "report.pdf", "/finance")
	chart := mustFile(t, store, "chart.png", "/finance/charts")
	policy := mustFile(t, store, "policy.pdf", "/hr")
	first := mustShare(t, store, report.ID, "alice", "7d")
	second := mustShare(t, store, chart.ID, "alice", "1d")
	untouched := mustShare(t, store, policy.ID, "bob", "7d")

	expectedFiles, expectedShares := 2, 2
	result, err := store.BatchRevoke(
		ShareFilter{Owner: "alice", Status: shareStatusActive},
		"SEC-42 隔离分享外链", "security-admin",
		&expectedFiles, &expectedShares,
	)
	if err != nil {
		t.Fatalf("BatchRevoke: %v", err)
	}
	if result.FileCount != 2 || result.ShareCount != 2 || result.AuditID == "" {
		t.Fatalf("unexpected result: %+v", result)
	}
	for _, id := range []string{first.ID, second.ID} {
		share, ok := store.Share(id)
		if !ok || !share.Revoked || share.RevokedAt == nil || share.BatchID != result.BatchID {
			t.Fatalf("share %s was not fully revoked: %+v", id, share)
		}
	}
	if share, _ := store.Share(untouched.ID); share.Revoked {
		t.Fatal("unmatched share was revoked")
	}

	reopened, err := OpenStore(dir, clock.Now)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	audits := reopened.Audits(10)
	if len(audits) != 1 {
		t.Fatalf("audit count after restart = %d, want 1", len(audits))
	}
	audit := audits[0]
	if audit.Action != "shares.batch_revoke" || audit.Reason != "SEC-42 隔离分享外链" ||
		audit.Actor != "security-admin" || audit.FileCount != 2 || audit.ShareCount != 2 {
		t.Fatalf("unexpected audit: %+v", audit)
	}
	if len(audit.Files) != 2 || len(audit.Shares) != 2 {
		t.Fatalf("audit detail incomplete: %+v", audit)
	}
	for _, id := range []string{first.ID, second.ID} {
		share, ok := reopened.Share(id)
		if !ok || !share.Revoked {
			t.Fatalf("revoked share %s was not retained after restart", id)
		}
	}
}

func TestBatchRevokeRollsBackWhenStateCommitFails(t *testing.T) {
	start := time.Date(2026, 11, 28, 13, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	clock := &testClock{at: start}
	store, err := OpenStore(dir, clock.Now)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	file := mustFile(t, store, "secret.txt", "/finance")
	first := mustShare(t, store, file.ID, "alice", "7d")
	second := mustShare(t, store, file.ID, "alice", "1d")

	original, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatalf("read original state: %v", err)
	}
	statePath := filepath.Join(dir, "state.json")
	if err := os.Remove(statePath); err != nil {
		t.Fatalf("remove state file: %v", err)
	}
	if err := os.Mkdir(statePath, 0o700); err != nil {
		t.Fatalf("replace state with directory: %v", err)
	}

	_, err = store.BatchRevoke(
		ShareFilter{Owner: "alice"}, "rollback test", "admin", nil, nil,
	)
	if err == nil {
		t.Fatal("BatchRevoke unexpectedly succeeded when rename must fail")
	}
	for _, id := range []string{first.ID, second.ID} {
		share, ok := store.Share(id)
		if !ok || share.Revoked {
			t.Fatalf("in-memory share %s was not rolled back: %+v", id, share)
		}
	}
	if audits := store.Audits(10); len(audits) != 0 {
		t.Fatalf("audit survived failed transaction: %+v", audits)
	}

	if err := os.Remove(statePath); err != nil {
		t.Fatalf("remove state directory: %v", err)
	}
	if err := os.WriteFile(statePath, original, 0o600); err != nil {
		t.Fatalf("restore state file: %v", err)
	}
	reopened, err := OpenStore(dir, clock.Now)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	for _, id := range []string{first.ID, second.ID} {
		share, ok := reopened.Share(id)
		if !ok || share.Revoked {
			t.Fatalf("on-disk share %s changed after failed commit: %+v", id, share)
		}
	}
	if audits := reopened.Audits(10); len(audits) != 0 {
		t.Fatalf("on-disk audit survived failed commit: %+v", audits)
	}
}

func TestStalePreviewCountsBlockRevoke(t *testing.T) {
	start := time.Date(2026, 11, 28, 14, 0, 0, 0, time.UTC)
	store, _ := newTestStore(t, start)
	file := mustFile(t, store, "one.txt", "/shared")
	first := mustShare(t, store, file.ID, "alice", "7d")
	expectedFiles, expectedShares := 1, 1
	_ = mustShare(t, store, file.ID, "alice", "1d")

	_, err := store.BatchRevoke(
		ShareFilter{Owner: "alice", Status: shareStatusActive},
		"stale test", "admin", &expectedFiles, &expectedShares,
	)
	var mismatch *CountMismatchError
	if !errors.As(err, &mismatch) {
		t.Fatalf("BatchRevoke error = %v, want CountMismatchError", err)
	}
	if mismatch.ActualShares != 2 {
		t.Fatalf("actual shares = %d, want 2", mismatch.ActualShares)
	}
	if share, _ := store.Share(first.ID); share.Revoked {
		t.Fatal("stale preview must not revoke any link")
	}
}
