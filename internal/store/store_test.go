package store

import (
	"path/filepath"
	"testing"
)

func TestStatePersistsAndReloadsInheritance(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	first, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	folder := mustCreate(t, first, RootID, "Persisted", NodeFolder)
	file := mustCreate(t, first, folder.ID, "inside.txt", NodeFile)
	mustRole(t, first, folder.ID, "u-alice-2", RoleEditor)
	if _, err := first.MoveNode(file.ID, RootID); err != nil {
		t.Fatal(err)
	}
	if _, err := first.MoveNode(file.ID, folder.ID); err != nil {
		t.Fatal(err)
	}

	second, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	permissions, err := second.ResolvePermissions(file.ID)
	if err != nil {
		t.Fatal(err)
	}
	entry, ok := findResolved(permissions.Effective, "u-alice-2")
	if !ok || entry.Role != RoleEditor || entry.Source.NodeID != folder.ID || entry.Source.Level != 2 {
		t.Fatalf("reloaded inheritance = %#v", entry)
	}
}
