package httpapi

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"teamfileshare/internal/guest"
)

func newTestServer(t *testing.T) (http.Handler, *guest.Service, string) {
	t.Helper()
	root := t.TempDir()
	for _, dir := range []string{"team/design", "team/reports", "public"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "team", "reports", "q4.md"), []byte("# q4"), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}
	store, err := guest.OpenStore(filepath.Join(t.TempDir(), "store.json"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	service := guest.NewService(store, root)
	members := map[string]Member{
		"member-token-alice": {ID: "u-alice", Name: "Alice", Token: "member-token-alice"},
	}
	return NewServer(service, members).Handler(), service, root
}

func doRequest(t *testing.T, handler http.Handler, method, path, token string, body any) (int, map[string]any) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		reader = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, reader)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	var decoded map[string]any
	if rec.Body.Len() > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil {
			t.Fatalf("decode response %q: %v", rec.Body.String(), err)
		}
	}
	return rec.Code, decoded
}

func TestMemberEndpointsRequireAuth(t *testing.T) {
	handler, _, _ := newTestServer(t)
	status, body := doRequest(t, handler, http.MethodGet, "/api/invitations", "", nil)
	if status != http.StatusUnauthorized || body["error"] == "" {
		t.Fatalf("expected 401 with error, got %d %v", status, body)
	}
}

func TestGuestInvitationLifecycleOverHTTP(t *testing.T) {
	handler, _, _ := newTestServer(t)

	createBody := map[string]any{
		"display_name": "外部顾问小陈",
		"passphrase":   "secret",
		"directories":  []string{"team/reports"},
		"expires_at":   time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
	}
	status, body := doRequest(t, handler, http.MethodPost, "/api/invitations", "member-token-alice", createBody)
	if status != http.StatusCreated {
		t.Fatalf("create status = %d body=%v", status, body)
	}
	invitationID, _ := body["id"].(string)
	invitationCode, _ := body["code"].(string)
	if hasPass, _ := body["has_passphrase"].(bool); !hasPass {
		t.Fatalf("expected has_passphrase=true, got %v", body)
	}

	status, body = doRequest(t, handler, http.MethodPost, "/api/guest/join", "", map[string]any{
		"code":       invitationCode,
		"passphrase": "wrong",
	})
	if status != http.StatusUnauthorized {
		t.Fatalf("wrong passphrase status = %d body=%v", status, body)
	}

	status, body = doRequest(t, handler, http.MethodPost, "/api/guest/join", "", map[string]any{
		"code":       invitationCode,
		"passphrase": "secret",
	})
	if status != http.StatusCreated {
		t.Fatalf("join status = %d body=%v", status, body)
	}
	guestToken, _ := body["token"].(string)
	if guestToken == "" {
		t.Fatalf("missing guest token: %v", body)
	}

	status, body = doRequest(t, handler, http.MethodGet, "/api/guest/directories", guestToken, nil)
	if status != http.StatusOK {
		t.Fatalf("directories status = %d body=%v", status, body)
	}

	status, body = doRequest(t, handler, http.MethodGet, "/api/guest/browse?path=team/reports", guestToken, nil)
	if status != http.StatusOK {
		t.Fatalf("browse status = %d body=%v", status, body)
	}

	status, _ = doRequest(t, handler, http.MethodGet, "/api/guest/browse?path=team/design", guestToken, nil)
	if status != http.StatusForbidden {
		t.Fatalf("unauthorized browse status = %d", status)
	}

	status, _ = doRequest(t, handler, http.MethodPost, "/api/invitations/"+invitationID+"/revoke", "member-token-alice", nil)
	if status != http.StatusOK {
		t.Fatalf("revoke status = %d", status)
	}

	status, _ = doRequest(t, handler, http.MethodGet, "/api/guest/directories", guestToken, nil)
	if status != http.StatusForbidden {
		t.Fatalf("revoked guest status = %d, want 403", status)
	}
}

func TestGuestEndpointsRejectAnonymous(t *testing.T) {
	handler, _, _ := newTestServer(t)
	status, _ := doRequest(t, handler, http.MethodGet, "/api/guest/directories", "", nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("anonymous guest status = %d, want 401", status)
	}
}
