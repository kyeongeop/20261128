package service

import (
	"errors"
	"path/filepath"
	"testing"

	"recovery-console/internal/security"
	"recovery-console/internal/store"
)

func newTestService(t *testing.T) (*Service, security.MasterKey) {
	t.Helper()
	var key security.MasterKey
	for i := range key {
		key[i] = byte(255 - i)
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "data.json"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	svc := &Service{Store: st, Key: key, CodesPerBatch: 4}
	if err := svc.CreateUser("alice", "Alice", "pw", false); err != nil {
		t.Fatalf("create user: %v", err)
	}
	return svc, key
}

func TestRotateReturnsPlaintextOnceAndRevokesOldBatch(t *testing.T) {
	svc, _ := newTestService(t)

	first, err := svc.Rotate("alice")
	if err != nil {
		t.Fatalf("first rotate: %v", err)
	}
	if len(first.Codes) != 4 {
		t.Fatalf("want 4 codes, got %d", len(first.Codes))
	}
	firstBatchID := first.View.BatchID

	second, err := svc.Rotate("alice")
	if err != nil {
		t.Fatalf("second rotate: %v", err)
	}
	if second.View.BatchID == firstBatchID {
		t.Fatal("rotation must create a new batch")
	}

	views, err := svc.Metadata("alice")
	if err != nil {
		t.Fatalf("metadata: %v", err)
	}
	if len(views) != 2 {
		t.Fatalf("want 2 batches retained, got %d", len(views))
	}
	for _, v := range views {
		if v.BatchID == firstBatchID && v.Active {
			t.Fatal("old batch must be inactive after rotation")
		}
	}

	// An old code must no longer redeem.
	if _, err := svc.Redeem("alice", first.Codes[0]); !errors.Is(err, ErrCodeRejected) {
		t.Fatalf("old code after rotation: got %v, want ErrCodeRejected", err)
	}
}

func TestRedeemIsSingleUse(t *testing.T) {
	svc, _ := newTestService(t)
	rotated, err := svc.Rotate("alice")
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	code := rotated.Codes[1]

	view, err := svc.Redeem("alice", code)
	if err != nil {
		t.Fatalf("first redeem: %v", err)
	}
	if view.Remaining != 3 {
		t.Fatalf("remaining after one redeem = %d, want 3", view.Remaining)
	}

	// Same code again, even with different formatting, must be rejected.
	if _, err := svc.Redeem("alice", " "+stringsToLower(code)+" "); !errors.Is(err, ErrCodeRejected) {
		t.Fatalf("second redeem: got %v, want ErrCodeRejected", err)
	}

	meta, err := svc.Metadata("alice")
	if err != nil {
		t.Fatalf("metadata: %v", err)
	}
	if meta[len(meta)-1].Remaining != 3 {
		t.Fatalf("metadata remaining = %d, want 3", meta[len(meta)-1].Remaining)
	}
}

func TestRedeemRejectsUnknownAndRevokedCodes(t *testing.T) {
	svc, _ := newTestService(t)
	if _, err := svc.Redeem("alice", "AAAA-BBBB-CCCC-DDDD"); !errors.Is(err, ErrNoActiveBatch) {
		t.Fatalf("redeem without batch: got %v, want ErrNoActiveBatch", err)
	}
	if _, err := svc.Rotate("alice"); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if _, err := svc.Redeem("alice", "ZZZZ-YYYY-XXXX-WWWW"); !errors.Is(err, ErrCodeRejected) {
		t.Fatalf("unknown code: got %v, want ErrCodeRejected", err)
	}
	if _, err := svc.Redeem("ghost", "AAAA-BBBB-CCCC-DDDD"); !errors.Is(err, ErrCodeRejected) {
		t.Fatalf("unknown user: got %v, want ErrCodeRejected", err)
	}
}

func TestDownloadDecryptsActiveBatchForOwner(t *testing.T) {
	svc, _ := newTestService(t)
	rotated, err := svc.Rotate("alice")
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	codes, view, err := svc.DownloadCodes("alice")
	if err != nil {
		t.Fatalf("download: %v", err)
	}
	if len(codes) != len(rotated.Codes) {
		t.Fatalf("downloaded %d codes, want %d", len(codes), len(rotated.Codes))
	}
	for i, want := range rotated.Codes {
		if codes[i] != want {
			t.Fatalf("downloaded code %d = %q, want %q", i, codes[i], want)
		}
	}
	if view.Remaining != 4 || !view.Active {
		t.Fatalf("download view = %+v", view)
	}
}

func TestRotateAsAdminDropsPlaintext(t *testing.T) {
	svc, _ := newTestService(t)
	view, err := svc.RotateAsAdmin("alice")
	if err != nil {
		t.Fatalf("admin rotate: %v", err)
	}
	if view == nil || !view.Active || view.Remaining != 4 {
		t.Fatalf("admin rotate view = %+v", view)
	}

	// The owner can still download the codes; the data file contains hashes
	// and an encrypted blob, never plaintext.
	codes, _, err := svc.DownloadCodes("alice")
	if err != nil || len(codes) != 4 {
		t.Fatalf("owner download after admin rotation: codes=%v err=%v", codes, err)
	}
}

func TestAuthenticate(t *testing.T) {
	svc, _ := newTestService(t)
	if _, err := svc.Authenticate("alice", "pw"); err != nil {
		t.Fatalf("valid login rejected: %v", err)
	}
	if _, err := svc.Authenticate("alice", "nope"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("bad password: got %v, want ErrInvalidCredentials", err)
	}
}

// stringsToLower only exists to prove canonicalization normalizes case; the
// code alphabet itself is upper-case so a lower-case entry is accepted.
func stringsToLower(s string) string {
	b := []byte(s)
	for i, ch := range b {
		if ch >= 'A' && ch <= 'Z' {
			b[i] = ch + 32
		}
	}
	return string(b)
}
