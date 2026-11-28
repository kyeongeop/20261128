package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"pkgrepo/internal/audit"
	"pkgrepo/internal/scope"
)

func TestTokenCreateListRevokeLifecycle(t *testing.T) {
	dataDir := t.TempDir()

	if err := runTokenCreate([]string{
		"--data", dataDir,
		"--purpose", scope.PurposePublish,
		"--namespace", "acme/team-a",
		"--package", "lib-*",
		"--desc", "ci publisher",
	}); err != nil {
		t.Fatalf("create: %v", err)
	}

	// Reject an invalid namespace and an invalid glob.
	if err := runTokenCreate([]string{
		"--data", dataDir, "--purpose", scope.PurposeReadonly, "--namespace", "../escape",
	}); err == nil {
		t.Fatal("expected invalid namespace rejection")
	}
	if err := runTokenCreate([]string{
		"--data", dataDir, "--purpose", scope.PurposeReadonly, "--namespace", "acme", "--package", "[bad",
	}); err == nil {
		t.Fatal("expected invalid pattern rejection")
	}

	// Custom purpose requires explicit actions.
	if err := runTokenCreate([]string{
		"--data", dataDir, "--purpose", scope.PurposeCustom, "--namespace", "acme",
	}); err == nil {
		t.Fatal("custom purpose without actions should fail")
	}

	// The on-disk database must contain no plaintext secret.
	dbData, err := os.ReadFile(filepath.Join(dataDir, "tokens", "tokens.json"))
	if err != nil {
		t.Fatal(err)
	}
	var records []map[string]any
	if err := json.Unmarshal(dbData, &records); err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 {
		t.Fatalf("expected one record, got %d", len(records))
	}
	if _, hasSecret := records[0]["secret"]; hasSecret {
		t.Fatal("plaintext secret must not be persisted")
	}

	id := records[0]["id"].(string)
	if err := runTokenRevoke([]string{"--data", dataDir, "--id", id}); err != nil {
		t.Fatalf("revoke: %v", err)
	}

	// Token management is itself audited.
	auditPath := filepath.Join(dataDir, "audit", "audit.log")
	auditData, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	var events []audit.Event
	for _, line := range splitLines(auditData) {
		var event audit.Event
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatal(err)
		}
		events = append(events, event)
	}
	var sawCreate, sawRevoke bool
	for _, event := range events {
		sawCreate = sawCreate || event.Action == "token.create"
		sawRevoke = sawRevoke || event.Action == "token.revoke"
	}
	if !sawCreate || !sawRevoke {
		t.Fatalf("missing management audit events: %+v", events)
	}
}

func splitLines(data []byte) []string {
	var lines []string
	start := 0
	for i, b := range data {
		if b != '\n' {
			continue
		}
		if i > start {
			lines = append(lines, string(data[start:i]))
		}
		start = i + 1
	}
	return lines
}
