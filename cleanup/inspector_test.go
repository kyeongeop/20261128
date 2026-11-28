package cleanup

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInspectClassifiesFourCategories(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "valid.txt"), "hello")
	writeTestFile(t, filepath.Join(root, "new", "reports", DirectoryMarkerFile), "dir-reports")
	if err := os.MkdirAll(filepath.Join(root, "new", "team"), 0o750); err != nil {
		t.Fatal(err)
	}

	permissions := []Permission{
		{ID: "p-valid", UserID: "u-active", Path: "valid.txt", Kind: KindFile},
		{ID: "p-deleted", UserID: "u-active", Path: "gone.txt", Kind: KindFile},
		{ID: "p-marker", UserID: "u-active", Path: "old/reports", Kind: KindDirectory, ResourceID: "dir-reports"},
		{ID: "p-disabled", UserID: "u-disabled", Path: "valid.txt", Kind: KindFile},
		{ID: "p-name", UserID: "u-active", Path: "old/team", Kind: KindDirectory},
	}
	items, summary, err := inspect(inspectInput{
		root:        root,
		permissions: permissions,
		users: []User{
			{ID: "u-active", Status: UserActive},
			{ID: "u-disabled", Status: UserDisabled},
		},
	})
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}

	wantSummary := PreviewSummary{
		FileDeleted:    1,
		DirectoryMoved: 2,
		UserDisabled:   1,
		Valid:          1,
	}
	if summary != wantSummary {
		t.Fatalf("summary = %+v, want %+v", summary, wantSummary)
	}
	assertItem(t, items[0], CategoryValid, ActionNone, "")
	assertItem(t, items[1], CategoryFileDeleted, ActionDeletePermission, "")
	assertItem(t, items[2], CategoryDirectoryMoved, ActionMovePermission, "new/reports")
	assertItem(t, items[3], CategoryUserDisabled, ActionDeletePermission, "")
	assertItem(t, items[4], CategoryDirectoryMoved, ActionMovePermission, "new/team")
}

func TestInspectUsesCatalogForMovedDirectory(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "relocated", "project"), 0o750); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(root, "projects", "project"), "reused old path")
	items, _, err := inspect(inspectInput{
		root: root,
		permissions: []Permission{{
			ID: "p-1", UserID: "u-1", Path: "projects/project",
			Kind: KindDirectory, ResourceID: "resource-1",
		}},
		users: []User{{ID: "u-1", Status: UserActive}},
		resources: []Resource{{
			ID: "resource-1", Path: "relocated/project", Kind: KindDirectory,
		}},
	})
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	assertItem(t, items[0], CategoryDirectoryMoved, ActionMovePermission, "relocated/project")
}

func TestInspectDoesNotEscapeRoot(t *testing.T) {
	root := t.TempDir()
	items, summary, err := inspect(inspectInput{
		root: root,
		permissions: []Permission{{
			ID: "p-1", UserID: "u-1", Path: "../outside", Kind: KindFile,
		}},
		users: []User{{ID: "u-1", Status: UserActive}},
	})
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	assertItem(t, items[0], CategoryFileDeleted, ActionDeletePermission, "")
	if summary.FileDeleted != 1 {
		t.Fatalf("summary = %+v", summary)
	}
}

func TestInspectDoesNotFollowIntermediateSymlink(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	writeTestFile(t, filepath.Join(outside, "secret.txt"), "not shared")
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	items, _, err := inspect(inspectInput{
		root: root,
		permissions: []Permission{{
			ID: "p-1", UserID: "u-1", Path: "link/secret.txt", Kind: KindFile,
		}},
		users: []User{{ID: "u-1", Status: UserActive}},
	})
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	assertItem(t, items[0], CategoryFileDeleted, ActionDeletePermission, "")
}

func assertItem(t *testing.T, item PreviewItem, category Category, action Action, newPath string) {
	t.Helper()
	if item.Category != category || item.Action != action || item.NewPath != newPath {
		t.Fatalf("item %s = {category:%s action:%s new_path:%q}, want {%s %s %q}",
			item.PermissionID, item.Category, item.Action, item.NewPath, category, action, newPath)
	}
}

func writeTestFile(t *testing.T, filename, contents string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(filename), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filename, []byte(contents), 0o640); err != nil {
		t.Fatal(err)
	}
}
