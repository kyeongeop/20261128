package store

import (
	"errors"
	"testing"
)

func mustCreate(t *testing.T, s *Store, parentID, name string, nodeType NodeType) NodeView {
	t.Helper()
	node, err := s.CreateNode(CreateNodeInput{ParentID: parentID, Name: name, Type: nodeType})
	if err != nil {
		t.Fatalf("create %s: %v", name, err)
	}
	return node
}

func mustRole(t *testing.T, s *Store, nodeID, userID, role string) Permissions {
	t.Helper()
	permissions, err := s.SetPermission(nodeID, userID, role)
	if err != nil {
		t.Fatalf("set %s for %s: %v", role, userID, err)
	}
	return permissions
}

func findResolved(entries []ResolvedPermission, userID string) (ResolvedPermission, bool) {
	for _, entry := range entries {
		if entry.User.ID == userID {
			return entry, true
		}
	}
	return ResolvedPermission{}, false
}

func TestDeepInheritanceAndMultiLevelOverride(t *testing.T) {
	s := NewMemory()
	levelTwo := mustCreate(t, s, RootID, "L2", NodeFolder)
	levelThree := mustCreate(t, s, levelTwo.ID, "L3", NodeFolder)
	levelFour := mustCreate(t, s, levelThree.ID, "L4", NodeFolder)
	levelFive := mustCreate(t, s, levelFour.ID, "L5", NodeFolder)
	file := mustCreate(t, s, levelFive.ID, "deep.txt", NodeFile)
	sibling := mustCreate(t, s, levelFive.ID, "sibling.txt", NodeFile)

	mustRole(t, s, RootID, "u-alice-1", RoleViewer)
	mustRole(t, s, levelTwo.ID, "u-alice-1", RoleEditor)
	mustRole(t, s, levelThree.ID, "u-alice-1", RoleViewer)
	mustRole(t, s, levelFour.ID, "u-alice-1", RoleManager)
	mustRole(t, s, levelFive.ID, "u-alice-1", RoleViewer)

	permissions, err := s.ResolvePermissions(file.ID)
	if err != nil {
		t.Fatal(err)
	}
	entry, ok := findResolved(permissions.Effective, "u-alice-1")
	if !ok {
		t.Fatal("deep file should inherit access from an ancestor")
	}
	if entry.Role != RoleViewer {
		t.Fatalf("role = %q, want viewer", entry.Role)
	}
	if entry.Source.NodeID != levelFive.ID || entry.Source.Level != 5 {
		t.Fatalf("source = %#v, want L5 at level 5", entry.Source)
	}
	if entry.Source.Kind != "inherited" {
		t.Fatalf("source kind = %q, want inherited", entry.Source.Kind)
	}

	mustRole(t, s, file.ID, "u-alice-1", RoleEditor)
	permissions, err = s.ResolvePermissions(file.ID)
	if err != nil {
		t.Fatal(err)
	}
	entry, _ = findResolved(permissions.Effective, "u-alice-1")
	if entry.Role != RoleEditor || entry.Source.Kind != "override" || entry.Source.NodeID != file.ID {
		t.Fatalf("file override not applied: %#v", entry)
	}

	siblingPermissions, err := s.ResolvePermissions(sibling.ID)
	if err != nil {
		t.Fatal(err)
	}
	siblingEntry, _ := findResolved(siblingPermissions.Effective, "u-alice-1")
	if siblingEntry.Role != RoleViewer || siblingEntry.Source.NodeID != levelFive.ID {
		t.Fatalf("single-file override leaked to sibling: %#v", siblingEntry)
	}

	if _, err := s.DeletePermission(file.ID, "u-alice-1"); err != nil {
		t.Fatal(err)
	}
	permissions, err = s.ResolvePermissions(file.ID)
	if err != nil {
		t.Fatal(err)
	}
	entry, _ = findResolved(permissions.Effective, "u-alice-1")
	if entry.Role != RoleViewer || entry.Source.NodeID != levelFive.ID {
		t.Fatalf("removing override should fall back to nearest ancestor: %#v", entry)
	}
}

func TestSameNameUsersUseStableIDs(t *testing.T) {
	s := NewMemory()
	users := s.Users()
	var alices []User
	for _, user := range users {
		if user.Username == "alice" {
			alices = append(alices, user)
		}
	}
	if len(alices) != 2 || alices[0].ID == alices[1].ID {
		t.Fatalf("expected two distinct users named alice, got %#v", alices)
	}
	file := mustCreate(t, s, RootID, "shared-notes.txt", NodeFile)
	mustRole(t, s, RootID, alices[0].ID, RoleViewer)
	mustRole(t, s, RootID, alices[1].ID, RoleViewer)
	mustRole(t, s, file.ID, alices[0].ID, RoleEditor)

	permissions, err := s.ResolvePermissions(file.ID)
	if err != nil {
		t.Fatal(err)
	}
	first, ok := findResolved(permissions.Effective, alices[0].ID)
	if !ok || first.Role != RoleEditor || first.Source.Kind != "override" {
		t.Fatalf("first alice override missing: %#v", first)
	}
	second, ok := findResolved(permissions.Effective, alices[1].ID)
	if !ok || second.Role != RoleViewer || second.Source.NodeID != RootID {
		t.Fatalf("second alice inherited the wrong rule: %#v", second)
	}

	mustRole(t, s, file.ID, alices[0].ID, RoleNone)
	permissions, err = s.ResolvePermissions(file.ID)
	if err != nil {
		t.Fatal(err)
	}
	denied, ok := findResolved(permissions.Denied, alices[0].ID)
	if !ok || denied.Source.Kind != "override" {
		t.Fatalf("first alice should be explicitly denied: %#v", denied)
	}
	second, ok = findResolved(permissions.Effective, alices[1].ID)
	if !ok || second.Role != RoleViewer {
		t.Fatalf("denying first alice changed second alice: %#v", second)
	}
}

func TestMoveRecomputesInheritanceWithoutGhostAccess(t *testing.T) {
	s := NewMemory()
	sourceParent := mustCreate(t, s, RootID, "Source", NodeFolder)
	targetParent := mustCreate(t, s, RootID, "Target", NodeFolder)
	movedFolder := mustCreate(t, s, sourceParent.ID, "Moved", NodeFolder)
	file := mustCreate(t, s, movedFolder.ID, "report.txt", NodeFile)

	mustRole(t, s, sourceParent.ID, "u-alice-1", RoleEditor)
	mustRole(t, s, targetParent.ID, "u-bob", RoleManager)

	moved, err := s.MoveNode(movedFolder.ID, targetParent.ID)
	if err != nil {
		t.Fatal(err)
	}
	if moved.Path != "/共享/Target/Moved" {
		t.Fatalf("moved path = %q", moved.Path)
	}
	permissions, err := s.ResolvePermissions(file.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := findResolved(permissions.Effective, "u-alice-1"); ok {
		t.Fatal("old parent inheritance leaked after move")
	}
	bob, ok := findResolved(permissions.Effective, "u-bob")
	if !ok || bob.Role != RoleManager || bob.Source.NodeID != targetParent.ID || bob.Source.Level != 2 {
		t.Fatalf("new inheritance not recomputed: %#v", bob)
	}
	if permissions.Node.Path != "/共享/Target/Moved/report.txt" {
		t.Fatalf("descendant path = %q", permissions.Node.Path)
	}
}

func TestMoveKeepsOnlyNodeOwnOverrideAndRejectsCycles(t *testing.T) {
	s := NewMemory()
	sourceParent := mustCreate(t, s, RootID, "A", NodeFolder)
	targetParent := mustCreate(t, s, RootID, "B", NodeFolder)
	child := mustCreate(t, s, sourceParent.ID, "Child", NodeFolder)
	file := mustCreate(t, s, sourceParent.ID, "override.txt", NodeFile)
	mustRole(t, s, sourceParent.ID, "u-bob", RoleManager)
	mustRole(t, s, file.ID, "u-alice-1", RoleEditor)

	if _, err := s.MoveNode(file.ID, targetParent.ID); err != nil {
		t.Fatal(err)
	}
	permissions, err := s.ResolvePermissions(file.ID)
	if err != nil {
		t.Fatal(err)
	}
	alice, ok := findResolved(permissions.Effective, "u-alice-1")
	if !ok || alice.Role != RoleEditor || alice.Source.Kind != "override" {
		t.Fatalf("node-owned override should travel with file: %#v", alice)
	}
	if _, ok := findResolved(permissions.Effective, "u-bob"); ok {
		t.Fatal("source parent grant should not travel with file")
	}

	_, err = s.MoveNode(sourceParent.ID, child.ID)
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("moving a folder into its descendant returned %v, want ErrInvalid", err)
	}
}
