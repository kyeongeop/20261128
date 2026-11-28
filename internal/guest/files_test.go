package guest

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func invitationFor(t *testing.T, service *Service, dirs ...string) *Invitation {
	t.Helper()
	req := validCreateRequest()
	req.Passphrase = ""
	req.Directories = dirs
	invitation, err := service.CreateInvitation(req, "u-alice")
	if err != nil {
		t.Fatalf("create invitation: %v", err)
	}
	return invitation
}

func TestGuestOnlySeesAuthorizedDirectory(t *testing.T) {
	now := time.Date(2026, 11, 28, 8, 0, 0, 0, time.UTC)
	service, _ := newTestService(t, now)
	invitation := invitationFor(t, service, "team/reports")

	if got := service.GuestDirectories(invitation); len(got) != 1 || got[0].Path != "team/reports" {
		t.Fatalf("unexpected visible directories: %+v", got)
	}
	if _, _, _, err := service.Resolve(invitation, "team/design/logo.svg"); !errors.Is(err, ErrDirectoryNotAllowed) {
		t.Fatalf("expected unauthorized design path to be blocked, got %v", err)
	}

	_, entries, err := service.ListDir(invitation, "team/reports")
	if err != nil {
		t.Fatalf("list authorized directory: %v", err)
	}
	if len(entries) != 1 || entries[0].Name != "q4.md" || entries[0].IsDir {
		t.Fatalf("unexpected entries: %+v", entries)
	}

	_, file, _, err := service.ReadFile(invitation, "team/reports/q4.md")
	if err != nil {
		t.Fatalf("read authorized file: %v", err)
	}
	defer file.Close()
	content, _ := io.ReadAll(file)
	if string(content) != "# q4" {
		t.Fatalf("unexpected file content: %q", content)
	}
}

func TestResolveBlocksPathTraversal(t *testing.T) {
	now := time.Date(2026, 11, 28, 8, 0, 0, 0, time.UTC)
	service, _ := newTestService(t, now)
	invitation := invitationFor(t, service, "team/reports")

	for _, attack := range []string{"team/reports/../../etc/passwd", "team/design"} {
		if _, _, _, err := service.Resolve(invitation, attack); !errors.Is(err, ErrDirectoryNotAllowed) {
			t.Fatalf("path %q should be blocked, got %v", attack, err)
		}
	}
}

func TestSyncMarksDeletedDirectory(t *testing.T) {
	now := time.Date(2026, 11, 28, 8, 0, 0, 0, time.UTC)
	service, root := newTestService(t, now)
	invitation := invitationFor(t, service, "team/reports")

	if err := os.RemoveAll(filepath.Join(root, "team", "reports")); err != nil {
		t.Fatalf("remove directory: %v", err)
	}
	changed, err := service.SyncOnce()
	if err != nil {
		t.Fatalf("sync: %v", err)
	}
	if changed != 1 {
		t.Fatalf("expected 1 changed invitation, got %d", changed)
	}
	updated, err := service.store.GetInvitationByID(invitation.ID)
	if err != nil {
		t.Fatalf("reload invitation: %v", err)
	}
	if updated.Directories[0].Exists || updated.Directories[0].MissingAt == "" {
		t.Fatalf("deleted directory should be marked missing: %+v", updated.Directories)
	}
	if got := service.GuestDirectories(updated); len(got) != 0 {
		t.Fatalf("guest should see no directory, got %+v", got)
	}
	if _, _, err := service.ListDir(updated, "team/reports"); !errors.Is(err, ErrDirectoryMissing) {
		t.Fatalf("expected missing directory error, got %v", err)
	}
}

func TestSyncFollowsMovedDirectory(t *testing.T) {
	now := time.Date(2026, 11, 28, 8, 0, 0, 0, time.UTC)
	service, root := newTestService(t, now)
	invitation := invitationFor(t, service, "team/reports")

	mustMkdir(t, filepath.Join(root, "archive"))
	if err := os.Rename(filepath.Join(root, "team", "reports"), filepath.Join(root, "archive", "reports")); err != nil {
		t.Fatalf("move directory: %v", err)
	}
	if _, err := service.SyncOnce(); err != nil {
		t.Fatalf("sync: %v", err)
	}
	updated, err := service.store.GetInvitationByID(invitation.ID)
	if err != nil {
		t.Fatalf("reload invitation: %v", err)
	}
	if updated.Directories[0].Path != "archive/reports" || !updated.Directories[0].Exists {
		t.Fatalf("moved directory should update authorization: %+v", updated.Directories)
	}

	_, entries, err := service.ListDir(updated, "archive/reports")
	if err != nil {
		t.Fatalf("list moved directory: %v", err)
	}
	if len(entries) != 1 || entries[0].Name != "q4.md" {
		t.Fatalf("moved directory contents unavailable: %+v", entries)
	}
	if _, _, _, err := service.Resolve(updated, "team/reports/q4.md"); !errors.Is(err, ErrDirectoryNotAllowed) {
		t.Fatalf("old path must be blocked after move, got %v", err)
	}
}

func TestOnDemandMarksMissingDirectory(t *testing.T) {
	now := time.Date(2026, 11, 28, 8, 0, 0, 0, time.UTC)
	service, root := newTestService(t, now)
	invitation := invitationFor(t, service, "team/reports")

	if err := os.RemoveAll(filepath.Join(root, "team", "reports")); err != nil {
		t.Fatalf("remove directory: %v", err)
	}
	if _, _, err := service.ListDir(invitation, "team/reports"); !errors.Is(err, ErrDirectoryMissing) {
		t.Fatalf("expected missing error, got %v", err)
	}
	updated, err := service.store.GetInvitationByID(invitation.ID)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if updated.Directories[0].Exists {
		t.Fatalf("on-demand access should mark directory missing")
	}
}
