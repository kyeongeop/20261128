package callback

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func newTestHTTPServer(t *testing.T) *httptest.Server {
	t.Helper()
	store, err := OpenStore(filepath.Join(t.TempDir(), "apps.json"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	svc, err := NewService(store, testWhitelist(t), []byte("test-secret"))
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	srv := httptest.NewServer(NewServer(svc))
	t.Cleanup(srv.Close)
	return srv
}

func postJSON(t *testing.T, url string, body any) (int, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	resp, err := http.Post(url, "application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("post %s: %v", url, err)
	}
	defer resp.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	return resp.StatusCode, out
}

func TestHTTPEndToEnd(t *testing.T) {
	srv := newTestHTTPServer(t)

	// Register with a messy URI; the response must surface the host diff.
	status, body := postJSON(t, srv.URL+"/api/apps", map[string]any{
		"id":            "app1",
		"name":          "App One",
		"redirect_uris": []string{"HTTPS://CRM.Apps.Example.COM:443/cb"},
		"actor":         "admin",
	})
	if status != http.StatusCreated {
		t.Fatalf("register status = %d, body = %v", status, body)
	}
	results, ok := body["results"].([]any)
	if !ok || len(results) != 1 {
		t.Fatalf("expected one result, got %v", body)
	}
	first := results[0].(map[string]any)
	norm := first["normalized"].(map[string]any)
	if norm["host"] != "crm.apps.example.com" {
		t.Errorf("normalized host = %v", norm["host"])
	}
	warnings, _ := first["warnings"].([]any)
	if len(warnings) == 0 {
		t.Error("expected warnings describing the host difference")
	}

	// Non-whitelisted host is rejected with 403.
	status, body = postJSON(t, srv.URL+"/api/apps", map[string]any{
		"id":            "app2",
		"redirect_uris": []string{"https://evil.net/cb"},
	})
	if status != http.StatusForbidden {
		t.Fatalf("expected 403, got %d (%v)", status, body)
	}

	// Two-step update: prepare, then confirm.
	status, change := postJSON(t, srv.URL+"/api/apps/app1/redirects:prepare", map[string]any{
		"redirect_uris": []string{"https://sso.example.com/cb"},
		"actor":         "admin2",
	})
	if status != http.StatusOK {
		t.Fatalf("prepare status = %d, body = %v", status, change)
	}
	token, _ := change["confirm_token"].(string)
	if token == "" {
		t.Fatal("missing confirm token")
	}
	before, _ := change["before"].([]any)
	if len(before) != 1 || before[0] != "https://crm.apps.example.com/cb" {
		t.Errorf("before = %v", change["before"])
	}

	status, confirmed := postJSON(t, srv.URL+"/api/apps/app1/redirects:confirm",
		map[string]any{"token": token})
	if status != http.StatusOK {
		t.Fatalf("confirm status = %d, body = %v", status, confirmed)
	}
	audit := confirmed["audit"].(map[string]any)
	after, _ := audit["after"].([]any)
	if len(after) != 1 || after[0] != "https://sso.example.com/cb" {
		t.Errorf("audit after = %v", audit["after"])
	}

	// Audit trail is queryable and keeps both values.
	resp, err := http.Get(srv.URL + "/api/apps/app1/audits")
	if err != nil {
		t.Fatalf("get audits: %v", err)
	}
	defer resp.Body.Close()
	var auditsBody struct {
		Audits []AuditRecord `json:"audits"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&auditsBody); err != nil {
		t.Fatalf("decode audits: %v", err)
	}
	if len(auditsBody.Audits) != 2 {
		t.Fatalf("expected create+update audits, got %+v", auditsBody.Audits)
	}
	upd := auditsBody.Audits[1]
	if upd.Action != "update" ||
		upd.Before[0] != "https://crm.apps.example.com/cb" ||
		upd.After[0] != "https://sso.example.com/cb" {
		t.Errorf("update audit = %+v", upd)
	}
}

func TestHTTPRejectsUnknownFields(t *testing.T) {
	srv := newTestHTTPServer(t)
	resp, err := http.Post(srv.URL+"/api/apps", "application/json",
		strings.NewReader(`{"id":"x","redirect_uris":["https://sso.example.com/cb"],"bogus":1}`))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", resp.StatusCode)
	}
}
