package repository

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"sync"
	"testing"
	"time"
)

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func newTestClock() *testClock {
	return &testClock{now: time.Date(2026, 11, 28, 3, 0, 0, 0, time.UTC)}
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func testRepository(t testing.TB, clock *testClock) *Repository {
	t.Helper()
	repo := NewRepository(WithClock(clock.Now))
	err := repo.AddVersion(Version{
		Package: "demo",
		Version: "1.0.0",
		Files: []File{
			{Path: "README.md", Mode: 0o644, Data: []byte("demo package\n")},
			{Path: "bin/demo", Mode: 0o755, Data: []byte("#!/bin/sh\necho demo\n")},
		},
	})
	if err != nil {
		t.Fatalf("AddVersion: %v", err)
	}
	return repo
}

func issueTestCredential(t testing.TB, repo *Repository, maxUses int, purpose string) IssuedCredential {
	t.Helper()
	issued, err := repo.IssueCredential(IssueParams{
		Package:   "demo",
		Version:   "1.0.0",
		Purpose:   purpose,
		ExpiresAt: repo.Now().Add(time.Hour),
		MaxUses:   maxUses,
	})
	if err != nil {
		t.Fatalf("IssueCredential: %v", err)
	}
	return issued
}

func TestOneTimeCredentialCanOnlyBeUsedOnce(t *testing.T) {
	clock := newTestClock()
	repo := testRepository(t, clock)
	issued := issueTestCredential(t, repo, 1, "ci-build")

	grant, err := repo.AcquireDownload(issued.Token, "", "", "")
	if err != nil {
		t.Fatalf("first AcquireDownload: %v", err)
	}
	if grant.Credential.RemainingUses != 0 || grant.Credential.Used != 1 {
		t.Fatalf("unexpected usage after first download: %+v", grant.Credential)
	}
	if len(grant.Version.Files) != 2 {
		t.Fatalf("binding returned %d files, want 2", len(grant.Version.Files))
	}

	if _, err := repo.AcquireDownload(issued.Token, "", "", ""); !errors.Is(err, ErrCredentialExhausted) {
		t.Fatalf("second AcquireDownload error = %v, want ErrCredentialExhausted", err)
	}
	info, err := repo.GetCredential(issued.Credential.ID)
	if err != nil {
		t.Fatal(err)
	}
	if info.Used != 1 || info.RemainingUses != 0 {
		t.Fatalf("usage = %d remaining = %d, want 1 and 0", info.Used, info.RemainingUses)
	}
}

func TestLimitedCredentialStopsAtLimit(t *testing.T) {
	clock := newTestClock()
	repo := testRepository(t, clock)
	issued := issueTestCredential(t, repo, 3, "release")

	for i := 1; i <= 3; i++ {
		grant, err := repo.AcquireDownload(issued.Token, "", "", "")
		if err != nil {
			t.Fatalf("use %d: %v", i, err)
		}
		if grant.Credential.RemainingUses != 3-i {
			t.Fatalf("use %d remaining = %d", i, grant.Credential.RemainingUses)
		}
	}
	if _, err := repo.AcquireDownload(issued.Token, "", "", ""); !errors.Is(err, ErrCredentialExhausted) {
		t.Fatalf("fourth use error = %v, want exhausted", err)
	}
}

func TestCredentialBindingsAndExpiry(t *testing.T) {
	clock := newTestClock()
	repo := testRepository(t, clock)
	issued := issueTestCredential(t, repo, 2, "ci-build")

	if _, err := repo.AcquireDownload(issued.Token, "", "", "interactive"); !errors.Is(err, ErrPurposeMismatch) {
		t.Fatalf("wrong purpose error = %v", err)
	}
	if _, err := repo.AcquireDownload(issued.Token, "other", "1.0.0", ""); !errors.Is(err, ErrPackageMismatch) {
		t.Fatalf("wrong package error = %v", err)
	}
	if _, err := repo.AcquireDownload(issued.Token, "demo", "2.0.0", ""); !errors.Is(err, ErrPackageMismatch) {
		t.Fatalf("wrong version error = %v", err)
	}
	if _, err := repo.AcquireDownload(issued.Token, "demo", "1.0.0", "ci-build"); err != nil {
		t.Fatalf("correct bindings failed: %v", err)
	}

	clock.Advance(time.Hour)
	if _, err := repo.AcquireDownload(issued.Token, "", "", ""); !errors.Is(err, ErrCredentialExpired) {
		t.Fatalf("at expiry error = %v, want expired", err)
	}
}

func TestRevokedCredentialCannotStartNewDownload(t *testing.T) {
	clock := newTestClock()
	repo := testRepository(t, clock)
	issued := issueTestCredential(t, repo, 2, "ci-build")

	info, err := repo.RevokeCredential(issued.Credential.ID)
	if err != nil {
		t.Fatal(err)
	}
	if info.RevokedAt == nil || info.Used != 0 {
		t.Fatalf("unexpected revoked info: %+v", info)
	}
	if _, err := repo.AcquireDownload(issued.Token, "", "", ""); !errors.Is(err, ErrCredentialRevoked) {
		t.Fatalf("download after revoke error = %v", err)
	}

	if _, err := repo.RevokeCredential(issued.Credential.ID); err != nil {
		t.Fatalf("idempotent revoke: %v", err)
	}
}

func TestOneTimeCredentialIsAtomicUnderConcurrency(t *testing.T) {
	clock := newTestClock()
	repo := testRepository(t, clock)
	issued := issueTestCredential(t, repo, 1, "ci-build")

	const workers = 32
	start := make(chan struct{})
	results := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := repo.AcquireDownload(issued.Token, "", "", "")
			results <- err
		}()
	}
	close(start)
	wg.Wait()
	close(results)

	successes := 0
	for err := range results {
		if err == nil {
			successes++
			continue
		}
		if !errors.Is(err, ErrCredentialExhausted) {
			t.Fatalf("unexpected concurrent error: %v", err)
		}
	}
	if successes != 1 {
		t.Fatalf("%d downloads succeeded, want exactly 1", successes)
	}
}

func TestTokenIsStoredOnlyAsSHA256Digest(t *testing.T) {
	clock := newTestClock()
	repo := testRepository(t, clock)
	issued := issueTestCredential(t, repo, 1, "ci-build")
	cred := repo.creds[issued.Credential.ID]
	if cred == nil {
		t.Fatal("credential not stored")
	}
	want := sha256.Sum256([]byte(issued.Token))
	if cred.tokenHash != want {
		t.Fatalf("stored token digest does not match token")
	}
}

func TestArchiveContentsAndDigest(t *testing.T) {
	clock := newTestClock()
	repo := testRepository(t, clock)
	version, err := repo.Version("demo", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	data, digest, err := BuildArchive(version)
	if err != nil {
		t.Fatal(err)
	}
	if got := sha256.Sum256(data); got != digest {
		t.Fatalf("archive digest mismatch")
	}

	tr := tar.NewReader(bytes.NewReader(data))
	seen := map[string]string{}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		content, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		seen[hdr.Name] = string(content)
	}
	if seen["README.md"] != "demo package\n" || seen["bin/demo"] == "" {
		t.Fatalf("archive files = %#v", seen)
	}
}

func TestAddVersionRejectsUnsafePathsAndDuplicates(t *testing.T) {
	clock := newTestClock()
	repo := NewRepository(WithClock(clock.Now))
	for _, name := range []string{"../escape", "a/../../b", "/absolute", "a\\b"} {
		err := repo.AddVersion(Version{
			Package: "demo", Version: name,
			Files: []File{{Path: name, Data: []byte("x")}},
		})
		if !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("path %q error = %v, want invalid input", name, err)
		}
	}
	err := repo.AddVersion(Version{
		Package: "demo", Version: "1.0.0",
		Files: []File{
			{Path: "same", Data: []byte("x")},
			{Path: "same", Data: []byte("y")},
		},
	})
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("duplicate path error = %v", err)
	}
}
