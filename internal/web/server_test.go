package web

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"sharedfolders/internal/store"
)

func newTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	app, err := New(store.NewMemory())
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(app.Handler())
	t.Cleanup(server.Close)
	return server
}

func TestPermissionPageShowsSourceLevelAndSameNameIDs(t *testing.T) {
	server := newTestServer(t)
	response, err := http.Get(server.URL + "/nodes/file-architecture/permissions")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	page := string(body)
	for _, expected := range []string{
		"当前文件覆盖",
		"第 5 级",
		"继承自第 3 级",
		"/共享/团队/工程",
		"u-alice-1",
		"u-alice-2",
		"继承链与来源层级",
	} {
		if !strings.Contains(page, expected) {
			t.Errorf("permission page does not contain %q", expected)
		}
	}
}

func TestIndexRendersDirectoryTreeAndDuplicateNames(t *testing.T) {
	server := newTestServer(t)
	response, err := http.Get(server.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	page := string(body)
	for _, expected := range []string{"共享目录树", "u-alice-1", "u-alice-2", "架构说明.md"} {
		if !strings.Contains(page, expected) {
			t.Errorf("index page does not contain %q", expected)
		}
	}
}

func TestMoveAPIReturnsRecomputedPermissions(t *testing.T) {
	server := newTestServer(t)
	response := postJSON(t, server.URL+"/api/nodes/file-architecture/move", `{"parent_id":"folder-team"}`)
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(response.Body)
		t.Fatalf("move status = %d: %s", response.StatusCode, body)
	}
	var payload struct {
		Node        store.NodeView    `json:"node"`
		Permissions store.Permissions `json:"permissions"`
	}
	if err := json.NewDecoder(response.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if payload.Node.Path != "/共享/团队/架构说明.md" {
		t.Fatalf("node path = %q", payload.Node.Path)
	}
	if payload.Permissions.Node.ID != "file-architecture" {
		t.Fatalf("permissions are for %q", payload.Permissions.Node.ID)
	}
	for _, entry := range payload.Permissions.Effective {
		if entry.User.ID == "u-bob" {
			t.Fatalf("old folder grant still effective after move: %#v", entry)
		}
		if entry.Source.NodeID == "folder-specs" || entry.Source.NodeID == "folder-eng" {
			t.Fatalf("source still points at old ancestry: %#v", entry.Source)
		}
	}
}

func TestReplacePermissionsAPI(t *testing.T) {
	server := newTestServer(t)
	request, err := http.NewRequest(http.MethodPut, server.URL+"/api/nodes/file-budget/permissions",
		strings.NewReader(`{"entries":[{"user_id":"u-bob","role":"manager"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(response.Body)
		t.Fatalf("PUT status = %d: %s", response.StatusCode, body)
	}
	var permissions store.Permissions
	if err := json.NewDecoder(response.Body).Decode(&permissions); err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, entry := range permissions.Effective {
		if entry.User.ID == "u-bob" && entry.Role == store.RoleManager && entry.Source.Kind == "override" {
			found = true
		}
	}
	if !found {
		t.Fatalf("replaced permission missing from response: %#v", permissions.Effective)
	}
}

func TestSameNameUsersCanBeOverriddenIndependentlyViaAPI(t *testing.T) {
	server := newTestServer(t)
	response := patchJSON(t, server.URL+"/api/nodes/file-architecture/permissions/u-alice-1", `{"role":"none"}`)
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(response.Body)
		t.Fatalf("PATCH status = %d: %s", response.StatusCode, body)
	}
	var permissions store.Permissions
	if err := json.NewDecoder(response.Body).Decode(&permissions); err != nil {
		t.Fatal(err)
	}
	var firstDenied, secondAllowed bool
	for _, entry := range permissions.Denied {
		if entry.User.ID == "u-alice-1" {
			firstDenied = true
		}
	}
	for _, entry := range permissions.Effective {
		if entry.User.ID == "u-alice-2" {
			secondAllowed = true
		}
	}
	if !firstDenied || !secondAllowed {
		t.Fatalf("same-name users were not isolated: denied=%v second=%v", firstDenied, secondAllowed)
	}
}

func postJSON(t *testing.T, url, body string) *http.Response {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

func patchJSON(t *testing.T, url, body string) *http.Response {
	t.Helper()
	request, err := http.NewRequest(http.MethodPatch, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	return response
}
