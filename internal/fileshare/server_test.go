package fileshare

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

const testToken = "test-admin-token"

type testEnv struct {
	server    *Server
	sharedDir string
}

func newTestServer(t *testing.T) *testEnv {
	t.Helper()
	base := t.TempDir()
	shared := filepath.Join(base, "shared")
	admin := filepath.Join(base, "admin")
	if err := os.MkdirAll(filepath.Join(shared, "docs"), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(shared, "docs", "plan.txt"), []byte("secret contents"), 0o644); err != nil {
		t.Fatalf("write file: %v", err)
	}
	server, err := NewServer(Config{SharedDir: shared, AdminDir: admin, AdminToken: testToken})
	if err != nil {
		t.Fatalf("server: %v", err)
	}
	t.Cleanup(func() { server.Close() })
	return &testEnv{server: server, sharedDir: shared}
}

func (e *testEnv) request(t *testing.T, method, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		reader = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, reader)
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	rec := httptest.NewRecorder()
	e.server.ServeHTTP(rec, req)
	return rec
}

func adminHeaders(extra map[string]string) map[string]string {
	headers := map[string]string{"Authorization": "Bearer " + testToken}
	for key, value := range extra {
		headers[key] = value
	}
	return headers
}

func TestListAndReadWhenUnfrozen(t *testing.T) {
	env := newTestServer(t)
	rec := env.request(t, http.MethodGet, "/files/docs/", nil, map[string]string{
		"X-Actor-Type": ActorUser, "X-Actor-Id": "u1",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("list status = %d, body %s", rec.Code, rec.Body.String())
	}

	rec = env.request(t, http.MethodGet, "/files/docs/plan.txt", nil, map[string]string{
		"X-Actor-Type": ActorGuest,
	})
	if rec.Code != http.StatusOK || rec.Body.String() != "secret contents" {
		t.Fatalf("read status = %d, body %q", rec.Code, rec.Body.String())
	}
}

func TestFreezeBlocksAllActorsAndKeepsData(t *testing.T) {
	env := newTestServer(t)

	rec := env.request(t, http.MethodPost, "/admin/freeze",
		map[string]string{"reason": "anomalous exfiltration"},
		adminHeaders(map[string]string{"X-Actor-Id": "admin-1"}))
	if rec.Code != http.StatusOK {
		t.Fatalf("freeze status = %d, body %s", rec.Code, rec.Body.String())
	}

	cases := []struct {
		name    string
		headers map[string]string
	}{
		{"user", map[string]string{"X-Actor-Type": ActorUser, "X-Actor-Id": "u1"}},
		{"guest", map[string]string{"X-Actor-Type": ActorGuest}},
		{"background", map[string]string{"X-Actor-Type": ActorBackground, "X-Actor-Id": "indexer"}},
	}
	for _, tc := range cases {
		rec := env.request(t, http.MethodGet, "/files/docs/", nil, tc.headers)
		if rec.Code != http.StatusLocked {
			t.Errorf("%s: list status = %d, want 423", tc.name, rec.Code)
		}
		rec = env.request(t, http.MethodGet, "/files/docs/plan.txt", nil, tc.headers)
		if rec.Code != http.StatusLocked {
			t.Errorf("%s: read status = %d, want 423", tc.name, rec.Code)
		}
	}

	if _, err := os.Stat(filepath.Join(env.sharedDir, "docs", "plan.txt")); err != nil {
		t.Fatalf("data must remain on disk during freeze: %v", err)
	}

	rec = env.request(t, http.MethodGet, "/admin/audit", nil, adminHeaders(nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("audit status = %d", rec.Code)
	}
	denied := 0
	for _, event := range decodeEvents(t, rec.Body.Bytes()) {
		if event.Action == "access_denied" && !event.Granted {
			denied++
		}
	}
	if denied != 6 {
		t.Fatalf("expected 6 denied events (3 actors x 2 ops), got %d", denied)
	}
}

func TestBackgroundIndexerDeniedWhileFrozen(t *testing.T) {
	env := newTestServer(t)
	indexer := NewBackgroundIndexer(env.server.store, 0)

	if err := indexer.ScanOnce(); err != nil {
		t.Fatalf("scan before freeze should pass: %v", err)
	}
	if err := env.server.freeze.Freeze("admin", "emergency"); err != nil {
		t.Fatalf("freeze: %v", err)
	}
	if err := indexer.ScanOnce(); !errors.Is(err, ErrDirectoryFrozen) {
		t.Fatalf("expected ErrDirectoryFrozen, got %v", err)
	}

	events := env.server.audit.Events(0)
	last := events[len(events)-1]
	if last.Actor != ActorBackground || last.Action != "access_denied" {
		t.Fatalf("background denial not audited: %+v", last)
	}
}

func TestUnfreezeRequiresReasonAndConfirmation(t *testing.T) {
	env := newTestServer(t)
	env.request(t, http.MethodPost, "/admin/freeze",
		map[string]string{"reason": "emergency"}, adminHeaders(nil))

	rec := env.request(t, http.MethodPost, "/admin/unfreeze",
		map[string]any{"reason": "", "confirm": true}, adminHeaders(nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("missing reason status = %d", rec.Code)
	}

	rec = env.request(t, http.MethodPost, "/admin/unfreeze",
		map[string]any{"reason": "resolved", "confirm": false}, adminHeaders(nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("missing confirmation status = %d", rec.Code)
	}

	rec = env.request(t, http.MethodPost, "/admin/unfreeze",
		map[string]any{"reason": "incident resolved", "confirm": true},
		adminHeaders(map[string]string{"X-Actor-Id": "admin-2"}))
	if rec.Code != http.StatusOK {
		t.Fatalf("unfreeze status = %d, body %s", rec.Code, rec.Body.String())
	}

	rec = env.request(t, http.MethodGet, "/files/docs/", nil, map[string]string{
		"X-Actor-Type": ActorUser,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("access after unfreeze status = %d", rec.Code)
	}
}

func TestAdminEndpointsRequireToken(t *testing.T) {
	env := newTestServer(t)
	for _, path := range []string{"/admin/status", "/admin/audit"} {
		rec := env.request(t, http.MethodGet, path, nil, nil)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s without token status = %d, want 401", path, rec.Code)
		}
	}
	rec := env.request(t, http.MethodPost, "/admin/freeze",
		map[string]string{"reason": "x"}, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("freeze without token status = %d", rec.Code)
	}
}

func TestHTTPRejectsPathTraversal(t *testing.T) {
	env := newTestServer(t)
	rec := env.request(t, http.MethodGet, "/files/../etc/passwd", nil,
		map[string]string{"X-Actor-Type": ActorUser})
	if rec.Code == http.StatusOK || bytes.Contains(rec.Body.Bytes(), []byte("root:")) {
		t.Fatalf("traversal must not succeed: status %d body %q", rec.Code, rec.Body.String())
	}
}

func TestFreezePersistsAcrossServerRestart(t *testing.T) {
	base := t.TempDir()
	shared := filepath.Join(base, "shared")
	admin := filepath.Join(base, "admin")
	cfg := Config{SharedDir: shared, AdminDir: admin, AdminToken: testToken}

	first, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("first server: %v", err)
	}
	if err := first.freeze.Freeze("admin", "emergency"); err != nil {
		t.Fatalf("freeze: %v", err)
	}
	first.Close()

	second, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("second server: %v", err)
	}
	defer second.Close()
	if !second.freeze.IsFrozen() {
		t.Fatal("freeze must remain active after restart")
	}
	_, err = second.store.List(Actor{ID: "u", Type: ActorUser}, "/")
	if !errors.Is(err, ErrDirectoryFrozen) {
		t.Fatalf("expected frozen error after restart, got %v", err)
	}
}

func decodeEvents(t *testing.T, raw []byte) []Event {
	t.Helper()
	var payload struct {
		Events []Event `json:"events"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("decode audit: %v", err)
	}
	return payload.Events
}
