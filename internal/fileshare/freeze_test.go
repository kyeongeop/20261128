package fileshare

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestFreezeUnfreezeFlow(t *testing.T) {
	manager := newTestManager(t)

	if manager.IsFrozen() {
		t.Fatal("directory should start unfrozen")
	}
	if err := manager.Freeze("admin-1", "suspected exfiltration"); err != nil {
		t.Fatalf("freeze: %v", err)
	}
	if !manager.IsFrozen() {
		t.Fatal("directory should be frozen")
	}

	if err := manager.Freeze("admin-1", "again"); !errors.Is(err, ErrAlreadyFrozen) {
		t.Fatalf("expected ErrAlreadyFrozen, got %v", err)
	}
	if err := manager.Unfreeze("admin-1", "", true); !errors.Is(err, ErrReasonRequired) {
		t.Fatalf("expected ErrReasonRequired, got %v", err)
	}
	if err := manager.Unfreeze("admin-1", "incident handled", false); !errors.Is(err, ErrConfirmRequired) {
		t.Fatalf("expected ErrConfirmRequired, got %v", err)
	}
	if err := manager.Unfreeze("admin-2", "incident handled", true); err != nil {
		t.Fatalf("unfreeze: %v", err)
	}
	if manager.IsFrozen() {
		t.Fatal("directory should be unfrozen")
	}

	status := manager.Status()
	if status.LastUnfreeze == nil || status.LastUnfreeze.Reason != "incident handled" {
		t.Fatalf("unexpected status: %+v", status)
	}
	if status.LastUnfreeze.Duration == "" {
		t.Fatal("expected freeze duration to be recorded")
	}
}

func TestFreezeStateSurvivesReload(t *testing.T) {
	adminDir := t.TempDir()
	manager, err := LoadFreezeManager(adminDir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if err := manager.Freeze("admin-1", "emergency"); err != nil {
		t.Fatalf("freeze: %v", err)
	}

	reloaded, err := LoadFreezeManager(adminDir)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if !reloaded.IsFrozen() {
		t.Fatal("freeze state should persist across reload")
	}
	if reloaded.Status().FreezeReason != "emergency" {
		t.Fatalf("unexpected reason: %q", reloaded.Status().FreezeReason)
	}
}

func TestUnfreezeOnNotFrozenFails(t *testing.T) {
	manager := newTestManager(t)
	if err := manager.Unfreeze("admin", "reason", true); !errors.Is(err, ErrNotFrozen) {
		t.Fatalf("expected ErrNotFrozen, got %v", err)
	}
}

func TestAuditLogRecordsAndReloads(t *testing.T) {
	adminDir := t.TempDir()
	log, err := OpenAuditLog(adminDir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	log.Record(Event{Action: "freeze", Actor: ActorUser, Granted: true})
	log.Record(Event{Action: "access_denied", Actor: ActorGuest, Granted: false})
	if err := log.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	reloaded, err := OpenAuditLog(adminDir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	events := reloaded.Events(0)
	if len(events) != 2 || events[1].Action != "access_denied" {
		t.Fatalf("unexpected events: %+v", events)
	}
}

func TestResolveBlocksPathTraversal(t *testing.T) {
	store := newTestStore(t)
	for _, rel := range []string{"../etc/passwd", "../../", "dir/../../secret"} {
		if _, err := store.resolve(rel); !errors.Is(err, ErrInvalidPath) {
			t.Fatalf("path %q should be rejected, got %v", rel, err)
		}
	}
	clean, err := store.resolve("docs/plan.txt")
	if err != nil {
		t.Fatalf("valid path rejected: %v", err)
	}
	if filepath.Dir(clean) != filepath.Join(store.root, "docs") {
		t.Fatalf("unexpected resolved path: %s", clean)
	}
}

func newTestManager(t *testing.T) *FreezeManager {
	t.Helper()
	manager, err := LoadFreezeManager(t.TempDir())
	if err != nil {
		t.Fatalf("manager: %v", err)
	}
	return manager
}

func newTestStore(t *testing.T) *Store {
	t.Helper()
	shared := filepath.Join(t.TempDir(), "shared")
	if err := os.MkdirAll(shared, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	store, err := NewStore(shared, newTestManager(t), mustAuditLog(t))
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	return store
}

func mustAuditLog(t *testing.T) *AuditLog {
	t.Helper()
	log, err := OpenAuditLog(t.TempDir())
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	t.Cleanup(func() { log.Close() })
	return log
}
