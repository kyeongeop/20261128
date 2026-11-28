package guest

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func newTestService(t *testing.T, now time.Time) (*Service, string) {
	t.Helper()
	root := t.TempDir()
	mustMkdir(t, filepath.Join(root, "team", "design"))
	mustMkdir(t, filepath.Join(root, "team", "reports"))
	mustWrite(t, filepath.Join(root, "team", "design", "logo.svg"), "<svg/>")
	mustWrite(t, filepath.Join(root, "team", "reports", "q4.md"), "# q4")

	store, err := OpenStore(filepath.Join(t.TempDir(), "store.json"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	service := NewService(store, root).WithClock(func() time.Time { return now })
	return service, root
}

func validCreateRequest() CreateInvitationRequest {
	return CreateInvitationRequest{
		DisplayName: "外部审计员小王",
		Passphrase:  "open-sesame",
		Directories: []string{"team/reports"},
		ExpiresAt:   time.Now().Add(2 * time.Hour).UTC().Format(time.RFC3339),
	}
}

func TestCreateInvitationValidatesInput(t *testing.T) {
	now := time.Date(2026, 11, 28, 8, 0, 0, 0, time.UTC)
	service, _ := newTestService(t, now)

	t.Run("rejects empty display name", func(t *testing.T) {
		req := validCreateRequest()
		req.DisplayName = "   "
		if _, err := service.CreateInvitation(req, "u-alice"); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput, got %v", err)
		}
	})

	t.Run("rejects past expiry", func(t *testing.T) {
		req := validCreateRequest()
		req.ExpiresAt = now.Add(-time.Minute).Format(time.RFC3339)
		if _, err := service.CreateInvitation(req, "u-alice"); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput, got %v", err)
		}
	})

	t.Run("rejects traversal and missing directory", func(t *testing.T) {
		for _, bad := range []string{"../escape", "/etc", "team/design/logo.svg", "team/missing"} {
			req := validCreateRequest()
			req.Directories = []string{bad}
			if _, err := service.CreateInvitation(req, "u-alice"); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("path %q: expected ErrInvalidInput, got %v", bad, err)
			}
		}
	})

	t.Run("accepts valid request and stores hashed passphrase", func(t *testing.T) {
		invitation, err := service.CreateInvitation(validCreateRequest(), "u-alice")
		if err != nil {
			t.Fatalf("create invitation: %v", err)
		}
		if invitation.Code == "" || invitation.ID == "" {
			t.Fatalf("expected generated id and code, got %+v", invitation)
		}
		if invitation.PassphraseHash == "" || invitation.PassphraseHash == "open-sesame" {
			t.Fatalf("passphrase must be hashed, got %q", invitation.PassphraseHash)
		}
		if invitation.Directories[0].Path != "team/reports" || !invitation.Directories[0].Exists {
			t.Fatalf("unexpected directories: %+v", invitation.Directories)
		}
	})
}

func TestJoinAndAuthenticate(t *testing.T) {
	now := time.Date(2026, 11, 28, 8, 0, 0, 0, time.UTC)
	service, _ := newTestService(t, now)
	invitation, err := service.CreateInvitation(validCreateRequest(), "u-alice")
	if err != nil {
		t.Fatalf("create invitation: %v", err)
	}

	if _, _, err := service.Join(invitation.Code, "wrong"); !errors.Is(err, ErrBadPassphrase) {
		t.Fatalf("expected bad passphrase, got %v", err)
	}

	session, joined, err := service.Join(invitation.Code, "open-sesame")
	if err != nil {
		t.Fatalf("join: %v", err)
	}
	if joined.ID != invitation.ID {
		t.Fatalf("joined invitation mismatch: %s", joined.ID)
	}

	authedSession, authedInvitation, err := service.Authenticate(session.Token)
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	if authedSession.Token != session.Token || authedInvitation.ID != invitation.ID {
		t.Fatalf("auth returned mismatched session/invitation")
	}
}

func TestRevokeBlocksGuestImmediately(t *testing.T) {
	now := time.Date(2026, 11, 28, 8, 0, 0, 0, time.UTC)
	service, _ := newTestService(t, now)
	invitation, err := service.CreateInvitation(validCreateRequest(), "u-alice")
	if err != nil {
		t.Fatalf("create invitation: %v", err)
	}
	session, _, err := service.Join(invitation.Code, "open-sesame")
	if err != nil {
		t.Fatalf("join: %v", err)
	}

	if _, err := service.Revoke(invitation.ID); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if _, _, err := service.Authenticate(session.Token); !errors.Is(err, ErrRevoked) {
		t.Fatalf("expected ErrRevoked after revoke, got %v", err)
	}
	if _, _, err := service.Join(invitation.Code, "open-sesame"); !errors.Is(err, ErrRevoked) {
		t.Fatalf("expected rejoin to be rejected, got %v", err)
	}
}

func TestExpirationBlocksGuest(t *testing.T) {
	start := time.Date(2026, 11, 28, 8, 0, 0, 0, time.UTC)
	current := start
	service, _ := newTestService(t, start)
	service.WithClock(func() time.Time { return current })

	invitation, err := service.CreateInvitation(validCreateRequest(), "u-alice")
	if err != nil {
		t.Fatalf("create invitation: %v", err)
	}
	session, _, err := service.Join(invitation.Code, "open-sesame")
	if err != nil {
		t.Fatalf("join: %v", err)
	}

	current = start.Add(3 * time.Hour)
	if _, _, err := service.Authenticate(session.Token); !errors.Is(err, ErrExpired) {
		t.Fatalf("expected ErrExpired, got %v", err)
	}
}

func TestOptionalPassphraseAllowsBlankJoin(t *testing.T) {
	now := time.Date(2026, 11, 28, 8, 0, 0, 0, time.UTC)
	service, _ := newTestService(t, now)
	req := validCreateRequest()
	req.Passphrase = ""
	invitation, err := service.CreateInvitation(req, "u-alice")
	if err != nil {
		t.Fatalf("create invitation: %v", err)
	}
	if invitation.PassphraseHash != "" {
		t.Fatalf("expected no passphrase hash")
	}
	if _, _, err := service.Join(invitation.Code, ""); err != nil {
		t.Fatalf("blank passphrase join should succeed: %v", err)
	}
}

func mustMkdir(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
}

func mustWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}
