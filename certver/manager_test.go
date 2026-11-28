package certver_test

import (
	"testing"
	"time"

	"github.com/kyeongeop/20261128/certver"
	"github.com/kyeongeop/20261128/internal/certtest"
)

func makeVersion(t *testing.T, now time.Time, serial int64) ([]byte, []byte, *certver.Version) {
	t.Helper()
	ca, err := certtest.NewCA("test-ca", now)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, err := ca.Issue(serial, []string{"gateway.local"}, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	version, err := certver.Parse(certPEM, keyPEM, now)
	if err != nil {
		t.Fatal(err)
	}
	return certPEM, keyPEM, version
}

func TestManagerPersistsAndRestoresPerNodeVersion(t *testing.T) {
	now := time.Now().UTC()
	v1Cert, v1Key, v1 := makeVersion(t, now, 1)
	v2Cert, v2Key, v2 := makeVersion(t, now, 2)
	if v1.Version == v2.Version {
		t.Fatal("different certificate pairs produced the same chain version")
	}

	dir := t.TempDir()
	manager, err := certver.OpenManager(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Activate(v1Cert, v1Key, now); err != nil {
		t.Fatal(err)
	}
	restoredAt := now.Add(2 * time.Second)
	if _, err := manager.Activate(v2Cert, v2Key, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	snapshot, err := manager.ActivateVersion(v1.Version, restoredAt)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Version != v1.Version || !snapshot.EffectiveAt.Equal(restoredAt) {
		t.Fatalf("unexpected restored snapshot: %+v", snapshot)
	}

	archived, err := manager.Archived(now)
	if err != nil {
		t.Fatal(err)
	}
	if len(archived) != 2 {
		t.Fatalf("archived versions=%d, want 2", len(archived))
	}

	reopened, err := certver.OpenManager(dir)
	if err != nil {
		t.Fatal(err)
	}
	active, ok := reopened.Active()
	if !ok || active.Version != v1.Version {
		t.Fatalf("reopened active=%+v ok=%t, want %s", active, ok, v1.Version)
	}
	if !active.EffectiveAt.Equal(restoredAt) {
		t.Fatalf("effective time=%s, want %s", active.EffectiveAt, restoredAt)
	}
}

func TestParseRejectsMismatchedKeyAndExpiredCertificate(t *testing.T) {
	now := time.Now().UTC()
	ca, err := certtest.NewCA("test-ca", now)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, _, err := ca.Issue(1, []string{"gateway.local"}, now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	_, otherKey, err := ca.Issue(2, []string{"other.local"}, now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := certver.Parse(certPEM, otherKey, now); err == nil {
		t.Fatal("mismatched private key was accepted")
	}

	expiredCert, expiredKey, err := ca.Issue(3, []string{"expired.local"}, now.Add(-2*time.Hour), now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := certver.Parse(expiredCert, expiredKey, now); err == nil {
		t.Fatal("expired certificate was accepted")
	}
}
