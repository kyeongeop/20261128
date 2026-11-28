package identity

import (
	"errors"
	"path/filepath"
	"testing"
)

func loadTestStore(t *testing.T) *Store {
	t.Helper()
	store, err := LoadFixture(filepath.Join("..", "..", "testdata", "roles.json"))
	if err != nil {
		t.Fatalf("load fixture: %v", err)
	}
	return store
}

func entryActions(entries []DiffEntry) []string {
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.Action)
	}
	return out
}

func TestComputeDiffAddedRemovedAndSensitive(t *testing.T) {
	store := loadTestStore(t)
	diff, err := store.ComputeDiff("viewer", []string{"users.read", "users.delete", "audit.read"})
	if err != nil {
		t.Fatalf("ComputeDiff: %v", err)
	}
	added := entryActions(diff.Added)
	removed := entryActions(diff.Removed)
	if len(added) != 2 || added[0] != "audit.read" || added[1] != "users.delete" {
		t.Fatalf("added = %v", added)
	}
	if len(removed) != 1 || removed[0] != "roles.read" {
		t.Fatalf("removed = %v", removed)
	}
	if !diff.HasSensitive {
		t.Fatal("expected HasSensitive for users.delete")
	}
	for _, e := range diff.Added {
		if e.Action == "users.delete" && !e.Sensitive {
			t.Fatal("users.delete must be flagged sensitive")
		}
	}
}

func TestComputeDiffInheritedImpact(t *testing.T) {
	store := loadTestStore(t)
	// 从 viewer 移除 users.read：operator/support/support-lead 通过继承失去它。
	diff, err := store.ComputeDiff("viewer", []string{"roles.read"})
	if err != nil {
		t.Fatalf("ComputeDiff: %v", err)
	}
	if len(diff.Inherited) != 3 {
		t.Fatalf("inherited impacts = %+v", diff.Inherited)
	}
	for _, imp := range diff.Inherited {
		if len(imp.Lost) != 1 || imp.Lost[0] != "users.read" {
			t.Fatalf("role %s lost = %v", imp.RoleID, imp.Lost)
		}
	}
	// 差异计算不得修改存储中的角色。
	role, _ := store.Role("viewer")
	if len(role.Actions) != 2 {
		t.Fatalf("store mutated by diff: %v", role.Actions)
	}
}

func TestComputeDiffUnknownAction(t *testing.T) {
	store := loadTestStore(t)
	_, err := store.ComputeDiff("viewer", []string{"users.read", "no.such"})
	var ua *UnknownActionError
	if !errors.As(err, &ua) {
		t.Fatalf("expected UnknownActionError, got %v", err)
	}
}

func TestEffectiveActionsInheritance(t *testing.T) {
	store := loadTestStore(t)
	eff, err := store.EffectiveActions("support-lead")
	if err != nil {
		t.Fatalf("EffectiveActions: %v", err)
	}
	for _, want := range []string{"users.read", "roles.read", "audit.read", "users.create"} {
		if !eff[want] {
			t.Fatalf("missing effective action %s in %v", want, eff)
		}
	}
}
