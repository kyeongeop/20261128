package service

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"path/filepath"
	"testing"
	"time"

	"pkgrepo/internal/store"
)

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time          { return c.t }
func (c *fakeClock) advance(d time.Duration) { c.t = c.t.Add(d) }

func newTestService(t *testing.T, cooldown time.Duration) (*Service, *fakeClock) {
	t.Helper()
	clk := &fakeClock{t: time.Date(2026, 11, 28, 8, 0, 0, 0, time.UTC)}
	svc, err := New(filepath.Join(t.TempDir(), "repo"), Config{
		Cooldown: cooldown,
		Now:      clk.now,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return svc, clk
}

func makeTar(t *testing.T, files map[string]string) io.Reader {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, content := range files {
		hdr := &tar.Header{Name: name, Mode: 0o644, Size: int64(len(content))}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(tw, content); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return &buf
}

func uploadPkg(t *testing.T, svc *Service, name, version, who string) (*store.Package, string) {
	t.Helper()
	pkg, sha, err := svc.Upload(name, version, who,
		makeTar(t, map[string]string{"app.txt": "hello " + name}))
	if err != nil {
		t.Fatalf("Upload: %v", err)
	}
	return pkg, sha
}

func sha256Hex(t *testing.T, files map[string]string) string {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, content := range files {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(content))})
		_, _ = io.WriteString(tw, content)
	}
	_ = tw.Close()
	sum := sha256.Sum256(buf.Bytes())
	return hex.EncodeToString(sum[:])
}

func TestUploadRejectsNonTarAndDuplicate(t *testing.T) {
	svc, _ := newTestService(t, time.Hour)
	if _, _, err := svc.Upload("lib", "1.0", "alice", bytes.NewReader([]byte("not a tar"))); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("want ErrBadRequest, got %v", err)
	}
	files := map[string]string{"app.txt": "hello lib"}
	pkg, sha := uploadPkgWith(t, svc, "lib", "1.0", "alice", files)
	if want := sha256Hex(t, files); sha != want {
		t.Fatalf("sha = %s, want whole-stream hash %s", sha, want)
	}
	if pkg.SHA256 != sha {
		t.Fatalf("package sha256 %s != returned %s", pkg.SHA256, sha)
	}
	if _, _, err := svc.Upload("lib", "1.0", "alice",
		makeTar(t, map[string]string{"x": "y"})); !errors.Is(err, ErrAlreadyExists) {
		t.Fatalf("want ErrAlreadyExists, got %v", err)
	}
}

func uploadPkgWith(t *testing.T, svc *Service, name, version, who string, files map[string]string) (*store.Package, string) {
	t.Helper()
	pkg, sha, err := svc.Upload(name, version, who, makeTar(t, files))
	if err != nil {
		t.Fatalf("Upload: %v", err)
	}
	return pkg, sha
}

func TestDownloadStaysAvailableDuringCoolingOff(t *testing.T) {
	svc, clk := newTestService(t, 24*time.Hour)
	uploadPkg(t, svc, "lib", "1.0", "alice")

	f, pkg, err := svc.Download("lib", "1.0", "bob")
	if err != nil {
		t.Fatalf("Download: %v", err)
	}
	f.Close()
	if pkg.Status != store.StatusActive {
		t.Fatalf("unexpected status %s", pkg.Status)
	}

	req, impact, err := svc.RequestDeletion("lib", "1.0", "alice")
	if err != nil {
		t.Fatalf("RequestDeletion: %v", err)
	}
	if req.Stage != store.StagePending || len(impact.Downloads) != 1 {
		t.Fatalf("unexpected request/impact: %+v %+v", req, impact)
	}

	// Pending packages remain downloadable so running pipelines survive.
	f, pkg, err = svc.Download("lib", "1.0", "bob")
	if err != nil {
		t.Fatalf("download while pending: %v", err)
	}
	f.Close()
	if pkg.Status != store.StatusPending {
		t.Fatalf("want pending_delete, got %s", pkg.Status)
	}

	// Second request while pending is rejected.
	if _, _, err := svc.RequestDeletion("lib", "1.0", "alice"); !errors.Is(err, ErrPendingExists) {
		t.Fatalf("want ErrPendingExists, got %v", err)
	}

	// Withdrawal restores active state.
	withdrawn, err := svc.Withdraw(req.ID, "alice", false)
	if err != nil {
		t.Fatalf("Withdraw: %v", err)
	}
	if withdrawn.Stage != store.StageWithdrawn {
		t.Fatalf("want withdrawn, got %s", withdrawn.Stage)
	}
	got, err := svc.GetPackage("lib", "1.0")
	if err != nil || got.Status != store.StatusActive {
		t.Fatalf("package not restored: %+v err=%v", got, err)
	}

	// After withdrawal a fresh request can be opened.
	req2, _, err := svc.RequestDeletion("lib", "1.0", "alice")
	if err != nil {
		t.Fatalf("re-request: %v", err)
	}
	clk.advance(25 * time.Hour)

	// Same account cannot confirm; a different admin can.
	if _, _, err := svc.Confirm(req2.ID, "alice"); !errors.Is(err, ErrDifferentAccount) {
		t.Fatalf("want ErrDifferentAccount, got %v", err)
	}
	confirmed, _, err := svc.Confirm(req2.ID, "carol")
	if err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	if confirmed.Stage != store.StageConfirmed || confirmed.Confirmer != "carol" {
		t.Fatalf("bad confirmation: %+v", confirmed)
	}
	if _, _, err := svc.Download("lib", "1.0", "bob"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted package still downloadable: %v", err)
	}
}
