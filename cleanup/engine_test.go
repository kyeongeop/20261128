package cleanup

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEnginePreviewAndBatchResume(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "valid.txt"), "keep")
	writeTestFile(t, filepath.Join(root, "new", "docs", DirectoryMarkerFile), "dir-docs")

	permissions := []Permission{
		{ID: "p-keep", UserID: "u-active", Path: "valid.txt", Kind: KindFile},
		{ID: "p-delete", UserID: "u-active", Path: "missing.txt", Kind: KindFile},
		{ID: "p-move", UserID: "u-active", Path: "old/docs", Kind: KindDirectory, ResourceID: "dir-docs"},
		{ID: "p-disabled", UserID: "u-disabled", Path: "valid.txt", Kind: KindFile},
	}
	engine, store := newTestEngine(t, root, permissions, []User{
		{ID: "u-active", Status: UserActive},
		{ID: "u-disabled", Status: UserDisabled},
	})

	preview, err := engine.Preview(context.Background())
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	if preview.Total != 4 || preview.Executable != 3 {
		t.Fatalf("preview total=%d executable=%d", preview.Total, preview.Executable)
	}
	if preview.Summary != (PreviewSummary{FileDeleted: 1, DirectoryMoved: 1, UserDisabled: 1, Valid: 1}) {
		t.Fatalf("summary = %+v", preview.Summary)
	}

	result, err := engine.Execute(context.Background(), preview.ID, ExecuteOptions{BatchSize: 1})
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if result.Job.Status != JobPartial || result.Job.NextIndex != 2 {
		t.Fatalf("first round job = %+v", result.Job)
	}
	if countApplied(t, result) != 1 {
		t.Fatalf("first round manifest = %+v", result.Manifest)
	}

	result, err = engine.Resume(context.Background(), result.Job.ID, ExecuteOptions{BatchSize: 1})
	if err != nil {
		t.Fatalf("resume round 2: %v", err)
	}
	if result.Job.Status != JobPartial || result.Job.NextIndex != 3 {
		t.Fatalf("second round job = %+v", result.Job)
	}

	result, err = engine.Resume(context.Background(), result.Job.ID, ExecuteOptions{BatchSize: 1})
	if err != nil {
		t.Fatalf("resume round 3: %v", err)
	}
	if result.Job.Status != JobCompleted || result.Job.NextIndex != 4 {
		t.Fatalf("final job = %+v", result.Job)
	}
	if len(result.Job.Rounds) != 3 {
		t.Fatalf("rounds = %d, want 3", len(result.Job.Rounds))
	}
	if countApplied(t, result) != 3 {
		t.Fatalf("manifest = %+v", result.Manifest)
	}

	finalPermissions, err := store.ListPermissions(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(finalPermissions) != 2 {
		t.Fatalf("permissions after cleanup = %+v", finalPermissions)
	}
	byID := permissionMap(finalPermissions)
	if _, exists := byID["p-delete"]; exists {
		t.Fatal("deleted permission still exists")
	}
	if byID["p-move"].Path != "new/docs" {
		t.Fatalf("moved permission path = %q", byID["p-move"].Path)
	}
	if _, exists := byID["p-disabled"]; exists {
		t.Fatal("disabled user's permission still exists")
	}

	execution, err := engine.GetExecution(context.Background(), result.Job.ID)
	if err != nil {
		t.Fatalf("get execution: %v", err)
	}
	if execution.Job.Status != JobCompleted {
		t.Fatalf("persisted job = %+v", execution.Job)
	}
}

func TestEngineResumesAfterFailedRound(t *testing.T) {
	root := t.TempDir()
	permissions := []Permission{
		{ID: "p-1", UserID: "u-1", Path: "gone-1.txt", Kind: KindFile},
		{ID: "p-2", UserID: "u-1", Path: "gone-2.txt", Kind: KindFile},
	}
	store := &flakyStore{
		permissions: permissions,
		failOn:      "p-2",
		failures:    1,
	}
	state := NewJSONStore("unused", "unused", "unused", t.TempDir())
	engine, err := NewEngine(EngineConfig{
		Root:        root,
		Permissions: store,
		Users:       staticUsers{{ID: "u-1", Status: UserActive}},
		State:       state,
		Now:         fixedClock(),
		NewID:       idSequence(),
	})
	if err != nil {
		t.Fatal(err)
	}

	preview, err := engine.Preview(context.Background())
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	result, err := engine.Execute(context.Background(), preview.ID, ExecuteOptions{})
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if result.Job.Status != JobFailed || result.Job.NextIndex != 1 {
		t.Fatalf("failed job = %+v", result.Job)
	}
	if result.Manifest.Changes[0].Status != ChangeApplied || result.Manifest.Changes[1].Status != ChangeFailed {
		t.Fatalf("failed manifest = %+v", result.Manifest)
	}
	if result.Job.LastFailure == "" {
		t.Fatal("failure was not recorded")
	}

	result, err = engine.Resume(context.Background(), result.Job.ID, ExecuteOptions{})
	if err != nil {
		t.Fatalf("resume: %v", err)
	}
	if result.Job.Status != JobCompleted || result.Job.NextIndex != 2 {
		t.Fatalf("resumed job = %+v", result.Job)
	}
	if result.Manifest.Changes[1].Status != ChangeApplied || result.Manifest.Changes[1].Attempts != 2 {
		t.Fatalf("resumed manifest = %+v", result.Manifest)
	}
	if store.deleted["p-1"] != 1 || store.deleted["p-2"] != 2 {
		t.Fatalf("delete calls = %+v", store.deleted)
	}
}

func TestEngineRejectsStalePreview(t *testing.T) {
	root := t.TempDir()
	store := &flakyStore{
		permissions: []Permission{{ID: "p-1", UserID: "u-1", Path: "gone.txt", Kind: KindFile}},
	}
	engine, err := NewEngine(EngineConfig{
		Root:        root,
		Permissions: store,
		Users:       staticUsers{{ID: "u-1", Status: UserActive}},
		State:       NewJSONStore("unused", "unused", "unused", t.TempDir()),
		Now:         fixedClock(),
		NewID:       idSequence(),
	})
	if err != nil {
		t.Fatal(err)
	}
	preview, err := engine.Preview(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	store.permissions[0].Path = "changed.txt"

	result, err := engine.Execute(context.Background(), preview.ID, ExecuteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if result.Job.Status != JobFailed || !strings.Contains(result.Job.LastFailure, ErrPermissionChanged.Error()) {
		t.Fatalf("job = %+v", result.Job)
	}
}

func countApplied(t *testing.T, result ExecutionResult) int {
	t.Helper()
	applied := 0
	for _, change := range result.Manifest.Changes {
		if change.Status == ChangeApplied {
			applied++
		}
	}
	return applied
}

func newTestEngine(t *testing.T, root string, permissions []Permission, users []User) (*Engine, *JSONStore) {
	t.Helper()
	dataDir := t.TempDir()
	permissionsPath := filepath.Join(dataDir, "permissions.json")
	usersPath := filepath.Join(dataDir, "users.json")
	stateDir := filepath.Join(dataDir, "state")
	writeTestJSON(t, permissionsPath, permissions)
	writeTestJSON(t, usersPath, users)
	store := NewJSONStore(permissionsPath, usersPath, filepath.Join(dataDir, "resources.json"), stateDir)
	engine, err := NewEngine(EngineConfig{
		Root:        root,
		Permissions: store,
		Users:       store,
		Resources:   store,
		State:       store,
		Now:         fixedClock(),
		NewID:       idSequence(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return engine, store
}

func writeTestJSON(t *testing.T, filename string, value any) {
	t.Helper()
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filename, data, 0o640); err != nil {
		t.Fatal(err)
	}
}

func permissionMap(permissions []Permission) map[string]Permission {
	result := make(map[string]Permission, len(permissions))
	for _, permission := range permissions {
		result[permission.ID] = permission
	}
	return result
}

func fixedClock() func() time.Time {
	value := time.Date(2026, 11, 28, 3, 0, 0, 0, time.UTC)
	return func() time.Time {
		value = value.Add(time.Second)
		return value
	}
}

func idSequence() func() string {
	next := 0
	return func() string {
		next++
		return "test-" + string(rune('a'+next-1))
	}
}

type staticUsers []User

func (users staticUsers) LoadUsers(context.Context) ([]User, error) {
	return append([]User(nil), users...), nil
}

type flakyStore struct {
	permissions []Permission
	failOn      string
	failures    int
	deleted     map[string]int
}

func (s *flakyStore) ListPermissions(context.Context) ([]Permission, error) {
	return append([]Permission(nil), s.permissions...), nil
}

func (s *flakyStore) DeletePermission(_ context.Context, id string) error {
	if s.deleted == nil {
		s.deleted = make(map[string]int)
	}
	s.deleted[id]++
	if id == s.failOn && s.failures > 0 {
		s.failures--
		return os.ErrPermission
	}
	for index := range s.permissions {
		if s.permissions[index].ID == id {
			s.permissions = append(s.permissions[:index], s.permissions[index+1:]...)
			return nil
		}
	}
	return nil
}

func (s *flakyStore) MovePermission(_ context.Context, id, newPath string) error {
	for index := range s.permissions {
		if s.permissions[index].ID == id {
			s.permissions[index].Path = newPath
			return nil
		}
	}
	return ErrPermissionNotFound
}
