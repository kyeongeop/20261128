package token

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pkgrepo/internal/scope"
)

func TestCreateLookupRevoke(t *testing.T) {
	dataDir := t.TempDir()
	store, err := New(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	created, err := store.Create(scope.PurposeReadonly, []string{scope.ActionRead}, "acme/team-a", "lib-*", "test")
	if err != nil {
		t.Fatal(err)
	}
	if created.Secret == "" || len(created.Secret) < 40 {
		t.Fatalf("weak secret: %q", created.Secret)
	}

	// Plaintext must never be persisted; only the SHA-256 hash is stored.
	data, err := os.ReadFile(filepath.Join(dataDir, "tokens", "tokens.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), created.Secret) {
		t.Fatal("plaintext secret persisted to disk")
	}

	record, err := store.Lookup(created.Secret)
	if err != nil {
		t.Fatal(err)
	}
	if record == nil || record.ID != created.Record.ID {
		t.Fatalf("lookup failed: %+v", record)
	}
	if record, err := store.Lookup("pkgrepo_not-a-real-secret"); err != nil || record != nil {
		t.Fatalf("unknown token must resolve to nil, got %v %v", record, err)
	}

	if err := store.Revoke(created.Record.ID); err != nil {
		t.Fatal(err)
	}
	if record, err := store.Lookup(created.Secret); err != nil || record != nil {
		t.Fatalf("revoked token must not authenticate: %v %v", record, err)
	}
	if err := store.Revoke("tok_does_not_exist"); err == nil {
		t.Fatal("expected error revoking unknown id")
	}
}
