package slo

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func newTestHandler(t *testing.T, now time.Time) (*AppHandler, *AppStore) {
	t.Helper()
	store := NewAppStore("app-1", []byte("app-secret"))
	handler := NewAppHandler(store, "https://idp.example.com")
	handler.WithClock(func() time.Time { return now }, time.Minute)
	return handler, store
}

func logoutClaimsFor(jti, sid string) LogoutClaims {
	claims := sampleClaims()
	claims.JWTID = jti
	claims.SessionID = sid
	return claims
}

func postLogout(t *testing.T, handler http.Handler, token string) *httptest.ResponseRecorder {
	t.Helper()
	body, _ := json.Marshal(logoutRequest{LogoutToken: token})
	req := httptest.NewRequest(http.MethodPost, "/backchannel-logout", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestAppHandlerLogsOutActiveSessionOnce(t *testing.T) {
	now := time.Unix(1_700_000_100, 0).UTC()
	handler, store := newTestHandler(t, now)
	store.PutSession("user-7", "sid-1", now)

	claims := logoutClaimsFor("evt-1", "sid-1")
	token, err := SignToken(claims, []byte("app-secret"))
	if err != nil {
		t.Fatal(err)
	}

	rec := postLogout(t, handler, token)
	if rec.Code != http.StatusOK {
		t.Fatalf("first logout status = %d, body=%s", rec.Code, rec.Body.String())
	}
	sess, _ := store.GetSession("sid-1")
	if sess.State != SessionLoggedOut {
		t.Fatalf("session state = %q, want logged_out", sess.State)
	}

	rec = postLogout(t, handler, token)
	if rec.Code != http.StatusOK {
		t.Fatalf("duplicate logout status = %d, body=%s", rec.Code, rec.Body.String())
	}
	var resp logoutResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.Duplicate {
		t.Fatal("second notification must be flagged duplicate")
	}
	sess, _ = store.GetSession("sid-1")
	if sess.State != SessionLoggedOut {
		t.Fatalf("session state changed after duplicate notification: %q", sess.State)
	}
}

func TestDuplicateTokenDoesNotKillNewSession(t *testing.T) {
	now := time.Unix(1_700_000_100, 0).UTC()
	handler, store := newTestHandler(t, now)

	store.PutSession("user-7", "sid-1", now)
	token, _ := SignToken(logoutClaimsFor("evt-1", "sid-1"), []byte("app-secret"))

	if rec := postLogout(t, handler, token); rec.Code != http.StatusOK {
		t.Fatalf("first logout: %d", rec.Code)
	}

	store.PutSession("user-7", "sid-2", now.Add(time.Minute))
	rec := postLogout(t, handler, token)
	if rec.Code != http.StatusOK {
		t.Fatalf("replayed logout: %d", rec.Code)
	}

	newSession, ok := store.GetSession("sid-2")
	if !ok || newSession.State != SessionActive {
		t.Fatalf("new session must stay active, got %+v ok=%v", newSession, ok)
	}
	oldSession, _ := store.GetSession("sid-1")
	if oldSession.State != SessionLoggedOut {
		t.Fatalf("old session must remain logged out, got %q", oldSession.State)
	}
}

func TestUnknownSessionIsStillMarkedProcessed(t *testing.T) {
	now := time.Unix(1_700_000_100, 0).UTC()
	handler, store := newTestHandler(t, now)

	token, _ := SignToken(logoutClaimsFor("evt-1", "sid-1"), []byte("app-secret"))
	if rec := postLogout(t, handler, token); rec.Code != http.StatusOK {
		t.Fatalf("logout without local session: %d %s", rec.Code, rec.Body.String())
	}
	if !store.HasProcessed("evt-1") {
		t.Fatal("event for unknown session must be recorded as processed")
	}

	store.PutSession("user-7", "sid-1", now.Add(2*time.Minute))
	if rec := postLogout(t, handler, token); rec.Code != http.StatusOK {
		t.Fatalf("replay: %d", rec.Code)
	}
	sess, _ := store.GetSession("sid-1")
	if sess.State != SessionActive {
		t.Fatal("replayed event after re-login must not log out the new session")
	}
}

func TestAppHandlerRejectsBadToken(t *testing.T) {
	now := time.Unix(1_700_000_100, 0).UTC()
	handler, store := newTestHandler(t, now)
	store.PutSession("user-7", "sid-1", now)

	badToken, _ := SignToken(logoutClaimsFor("evt-1", "sid-1"), []byte("wrong-secret"))
	rec := postLogout(t, handler, badToken)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad signature status = %d, want 401", rec.Code)
	}
	sess, _ := store.GetSession("sid-1")
	if sess.State != SessionActive {
		t.Fatal("session must remain active after rejected token")
	}

	wrongAudience := logoutClaimsFor("evt-1", "sid-1")
	wrongAudience.Audience = "other-app"
	otherToken, _ := SignToken(wrongAudience, []byte("app-secret"))
	rec = postLogout(t, handler, otherToken)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad audience status = %d, want 401", rec.Code)
	}
}
