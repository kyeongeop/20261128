package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"identityconsole/internal/identity"
)

func newTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	store, err := identity.LoadFixture(filepath.Join("..", "..", "testdata", "roles.json"))
	if err != nil {
		t.Fatalf("load fixture: %v", err)
	}
	srv := httptest.NewServer(New(store, identity.NewChangeService(store)))
	t.Cleanup(srv.Close)
	return srv
}

func postJSON(t *testing.T, url string, body any) (int, map[string]any) {
	t.Helper()
	data, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	resp, err := http.Post(url, "application/json", bytes.NewReader(data))
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	defer resp.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	return resp.StatusCode, out
}

func TestProposeReturnsDiffView(t *testing.T) {
	srv := newTestServer(t)
	status, body := postJSON(t, srv.URL+"/api/roles/viewer/changes", map[string]any{
		"requester": "alice",
		"actions":   []string{"users.read", "users.delete"},
	})
	if status != http.StatusCreated {
		t.Fatalf("status = %d, body = %v", status, body)
	}
	if body["status"] != identity.StatusPending {
		t.Fatalf("change status = %v", body["status"])
	}
	diff, ok := body["diff"].(map[string]any)
	if !ok {
		t.Fatalf("missing diff in %v", body)
	}
	if diff["has_sensitive"] != true {
		t.Fatalf("has_sensitive = %v", diff["has_sensitive"])
	}
	added := diff["added"].([]any)
	if len(added) != 1 || added[0].(map[string]any)["action"] != "users.delete" {
		t.Fatalf("added = %v", added)
	}
	removed := diff["removed"].([]any)
	if len(removed) != 1 || removed[0].(map[string]any)["action"] != "roles.read" {
		t.Fatalf("removed = %v", removed)
	}
	impacts := diff["inherited_impact"].([]any)
	if len(impacts) != 3 {
		t.Fatalf("inherited impacts = %v", impacts)
	}
}

func TestFullApprovalFlowOverHTTP(t *testing.T) {
	srv := newTestServer(t)
	status, change := postJSON(t, srv.URL+"/api/roles/viewer/changes", map[string]any{
		"requester": "alice",
		"actions":   []string{"users.read", "roles.read", "users.delete", "audit.read"},
	})
	if status != http.StatusCreated {
		t.Fatalf("propose: %d %v", status, change)
	}
	id := change["id"].(string)

	// 自审批被拒绝。
	status, _ = postJSON(t, srv.URL+"/api/changes/"+id+"/approve", map[string]any{
		"approver": "alice",
	})
	if status != http.StatusForbidden {
		t.Fatalf("self approval status = %d", status)
	}

	// 另一名管理员部分批准：仅批准 audit.read。
	status, approved := postJSON(t, srv.URL+"/api/changes/"+id+"/approve", map[string]any{
		"approver": "bob",
		"actions":  []string{"audit.read"},
	})
	if status != http.StatusOK {
		t.Fatalf("approve: %d %v", status, approved)
	}
	if approved["status"] != identity.StatusApproved {
		t.Fatalf("status = %v", approved["status"])
	}

	status, applied := postJSON(t, srv.URL+"/api/changes/"+id+"/apply", map[string]any{})
	if status != http.StatusOK {
		t.Fatalf("apply: %d %v", status, applied)
	}
	if applied["status"] != identity.StatusApplied {
		t.Fatalf("status = %v", applied["status"])
	}

	resp, err := http.Get(srv.URL + "/api/roles/viewer")
	if err != nil {
		t.Fatalf("GET role: %v", err)
	}
	defer resp.Body.Close()
	var role map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&role); err != nil {
		t.Fatalf("decode role: %v", err)
	}
	actions := role["actions"].([]any)
	got := map[string]bool{}
	for _, a := range actions {
		got[a.(string)] = true
	}
	if got["users.delete"] {
		t.Fatalf("rejected sensitive action applied: %v", actions)
	}
	if !got["audit.read"] {
		t.Fatalf("approved action missing: %v", actions)
	}
}

func TestUnknownRoleReturns404(t *testing.T) {
	srv := newTestServer(t)
	resp, err := http.Get(srv.URL + "/api/roles/nope")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d", resp.StatusCode)
	}
}
