package terminate_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"identity-console/internal/notify"
	"identity-console/internal/session"
	"identity-console/internal/terminate"
)

func setup(t *testing.T, endpoints map[string]notify.AppEndpoint) (*session.Store, *session.ConnectionRegistry, *notify.Notifier, *terminate.Service) {
	t.Helper()
	dir := t.TempDir()
	store, err := session.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	notifier, err := notify.NewNotifier(endpoints, filepath.Join(dir, "retry_queue.json"), 3, time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	conns := session.NewConnectionRegistry()
	svc, err := terminate.NewService(store, conns, notifier, dir)
	if err != nil {
		t.Fatal(err)
	}
	return store, conns, notifier, svc
}

func addSession(t *testing.T, store *session.Store, user, device, app string, createdAt time.Time) session.Session {
	t.Helper()
	id, _ := session.NewID("sess")
	_, hash, _ := session.NewRefreshToken()
	sess := session.Session{
		ID:               id,
		UserID:           user,
		DeviceID:         device,
		AppID:            app,
		CreatedAt:        createdAt,
		ExpiresAt:        createdAt.Add(24 * time.Hour),
		Status:           session.StatusActive,
		RefreshTokenHash: hash,
	}
	if err := store.Create(sess); err != nil {
		t.Fatal(err)
	}
	return sess
}

func TestTerminateFiltersAndRevokes(t *testing.T) {
	var mailHits, crmHits, crmHealthy atomic.Int32
	mailSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mailHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer mailSrv.Close()
	crmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		crmHits.Add(1)
		if crmHealthy.Load() == 0 {
			w.WriteHeader(http.StatusInternalServerError) // app cannot be notified
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer crmSrv.Close()

	endpoints := map[string]notify.AppEndpoint{
		"mail-app": {AppID: "mail-app", CallbackURL: mailSrv.URL},
		"crm-app":  {AppID: "crm-app", CallbackURL: crmSrv.URL},
	}
	store, conns, notifier, svc := setup(t, endpoints)

	now := time.Now()
	victim := addSession(t, store, "alice", "laptop-1", "mail-app", now.Add(-time.Hour))
	victimCRM := addSession(t, store, "alice", "phone-1", "crm-app", now.Add(-2*time.Hour))
	tooNew := addSession(t, store, "alice", "laptop-1", "mail-app", now.Add(time.Hour))
	otherUser := addSession(t, store, "bob", "laptop-1", "mail-app", now.Add(-time.Hour))

	conn := conns.Register(victim.ID, "conn-1")

	cutoff := now // only sessions created before now
	job, err := svc.Terminate(context.Background(), session.TerminationFilter{
		UserIDs:       []string{"alice"},
		CreatedBefore: &cutoff,
	}, "account at risk", "admin-1")
	if err != nil {
		t.Fatal(err)
	}

	if len(job.TerminatedIDs) != 2 {
		t.Fatalf("expected 2 terminated sessions, got %d", len(job.TerminatedIDs))
	}
	for _, id := range []string{victim.ID, victimCRM.ID} {
		sess, _ := store.Get(id)
		if sess.Status != session.StatusTerminated {
			t.Fatalf("session %s still %s", id, sess.Status)
		}
	}
	for _, id := range []string{tooNew.ID, otherUser.ID} {
		sess, _ := store.Get(id)
		if sess.Status != session.StatusActive {
			t.Fatalf("session %s should stay active, got %s", id, sess.Status)
		}
	}

	select {
	case <-conn.Done():
	case <-time.After(time.Second):
		t.Fatal("active connection was not closed")
	}

	if mailHits.Load() != 1 {
		t.Fatalf("mail-app notified %d times, want 1", mailHits.Load())
	}
	if len(job.UnnotifiedApps) != 1 || job.UnnotifiedApps[0] != "crm-app" {
		t.Fatalf("unnotified apps = %v, want [crm-app]", job.UnnotifiedApps)
	}
	queue := notifier.Queue()
	if len(queue) != 1 || queue[0].AppID != "crm-app" {
		t.Fatalf("retry queue = %+v, want one crm-app item", queue)
	}

	// Retry succeeds once the app recovers.
	crmHealthy.Store(1)
	remaining := notifier.DrainDue(context.Background(), time.Now().Add(time.Second), false)
	if len(remaining) != 0 {
		t.Fatalf("retry queue not drained: %+v", remaining)
	}
}

func TestRefreshAndAccessTokenDieWithSession(t *testing.T) {
	store, _, _, svc := setup(t, map[string]notify.AppEndpoint{})
	issuer := session.NewTokenIssuer([]byte("test-secret"), 15*time.Minute)

	rawRefresh, hash, _ := session.NewRefreshToken()
	id, _ := session.NewID("sess")
	sess := session.Session{
		ID:               id,
		UserID:           "alice",
		DeviceID:         "laptop-1",
		AppID:            "mail-app",
		CreatedAt:        time.Now(),
		ExpiresAt:        time.Now().Add(24 * time.Hour),
		Status:           session.StatusActive,
		RefreshTokenHash: hash,
	}
	if err := store.Create(sess); err != nil {
		t.Fatal(err)
	}
	access, err := issuer.Issue(sess, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := issuer.Verify(access, time.Now()); err != nil {
		t.Fatalf("access token should verify before termination: %v", err)
	}

	if _, err := svc.Terminate(context.Background(), session.TerminationFilter{UserIDs: []string{"alice"}}, "risk", "admin"); err != nil {
		t.Fatal(err)
	}

	if _, err := store.ActiveByRefreshHash(session.HashRefreshToken(rawRefresh)); err != session.ErrNotFound {
		t.Fatalf("refresh token should be dead, got %v", err)
	}
	claims, err := issuer.Verify(access, time.Now())
	if err != nil {
		t.Fatalf("signature check should still pass: %v", err)
	}
	stored, _ := store.Get(claims.SessionID)
	if stored.Status == session.StatusActive {
		t.Fatal("access token session should no longer be active")
	}
}
