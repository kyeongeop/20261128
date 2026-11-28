package httpapi

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"fileshare/internal/timeline"
)

func newTestServer(t *testing.T) (*httptest.Server, *timeline.Store) {
	t.Helper()
	store, err := timeline.NewStore(filepath.Join(t.TempDir(), "store.json"))
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{
		Store:      store,
		DetailPage: []byte("<!doctype html>detail"),
		IndexPage:  []byte("<!doctype html>index"),
	}
	return httptest.NewServer(srv.NewMux()), store
}

func doJSON(t *testing.T, method, url string, body any) (int, map[string]any) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(res.Body)
	out := map[string]any{}
	if len(data) > 0 {
		_ = json.Unmarshal(data, &out)
	}
	return res.StatusCode, out
}

func createFileThroughAPI(t *testing.T, base string) string {
	t.Helper()
	status, body := doJSON(t, http.MethodPost, base+"/api/files", map[string]string{
		"name": "brief.pdf", "path": "/teams/design/brief.pdf", "owner_id": "user_owner",
	})
	if status != http.StatusCreated {
		t.Fatalf("create file status=%d body=%v", status, body)
	}
	return body["file"].(map[string]any)["id"].(string)
}

func TestFullTimelineFlow(t *testing.T) {
	srv, _ := newTestServer(t)
	defer srv.Close()
	fileID := createFileThroughAPI(t, srv.URL)

	// Report a download twice: the second report is a duplicate, not a new row.
	payload := map[string]any{
		"action":      "downloaded",
		"actor_id":    "user_7",
		"occurred_at": time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC),
		"version_id":  fileID + "_v1",
	}
	status, first := doJSON(t, http.MethodPost, srv.URL+"/api/files/"+fileID+"/events", payload)
	if status != http.StatusCreated {
		t.Fatalf("ingest status=%d body=%v", status, first)
	}
	status, second := doJSON(t, http.MethodPost, srv.URL+"/api/files/"+fileID+"/events", payload)
	if status != http.StatusOK || second["duplicate"] != true {
		t.Fatalf("duplicate should be 200 with duplicate=true, got %d %v", status, second)
	}

	status, _ = doJSON(t, http.MethodGet, srv.URL+"/api/files/"+fileID+"/timeline", nil)
	if status != http.StatusOK {
		t.Fatalf("timeline status=%d", status)
	}

	// Decode typed events for assertions.
	res, err := http.Get(srv.URL + "/api/files/" + fileID + "/timeline?actor_id=user_7")
	if err != nil {
		t.Fatal(err)
	}
	var filtered []timeline.Event
	if err := json.NewDecoder(res.Body).Decode(&filtered); err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if len(filtered) != 1 || filtered[0].Action != timeline.ActionDownloaded {
		t.Fatalf("actor filter returned %+v", filtered)
	}

	// Time window outside the event returns nothing; invalid time returns 400.
	res2, _ := http.Get(srv.URL + "/api/files/" + fileID + "/timeline?from=2030-01-01T00:00:00Z")
	var empty []timeline.Event
	json.NewDecoder(res2.Body).Decode(&empty)
	res2.Body.Close()
	if len(empty) != 0 {
		t.Fatalf("future window should be empty, got %+v", empty)
	}
	res3, _ := http.Get(srv.URL + "/api/files/" + fileID + "/timeline?from=not-a-time")
	if res3.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad time should be 400, got %d", res3.StatusCode)
	}
	res3.Body.Close()
	res4, _ := http.Get(srv.URL + "/api/files/" + fileID + "/timeline?action=hacked")
	if res4.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad action should be 400, got %d", res4.StatusCode)
	}
	res4.Body.Close()

	// Delete the event, then re-report: tombstone must reject resurrection.
	key := filtered[0].Key
	req, _ := http.NewRequest(http.MethodDelete,
		srv.URL+"/api/files/"+fileID+"/events/"+key, nil)
	delRes, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if delRes.StatusCode != http.StatusNoContent {
		t.Fatalf("delete status=%d", delRes.StatusCode)
	}
	delRes.Body.Close()
	status, dead := doJSON(t, http.MethodPost, srv.URL+"/api/files/"+fileID+"/events", payload)
	if status != http.StatusConflict {
		t.Fatalf("tombstoned re-report should be 409, got %d %v", status, dead)
	}
}

func TestVersionAndPages(t *testing.T) {
	srv, _ := newTestServer(t)
	defer srv.Close()
	fileID := createFileThroughAPI(t, srv.URL)

	status, body := doJSON(t, http.MethodPost,
		srv.URL+"/api/files/"+fileID+"/versions", map[string]string{"label": "edited"})
	if status != http.StatusCreated {
		t.Fatalf("add version status=%d body=%v", status, body)
	}
	versionID := body["id"].(string)

	status, evBody := doJSON(t, http.MethodPost, srv.URL+"/api/files/"+fileID+"/events", map[string]any{
		"action":      "previewed",
		"actor_id":    "user_9",
		"occurred_at": time.Now().UTC(),
		"version_id":  versionID,
	})
	if status != http.StatusCreated {
		t.Fatalf("event with version status=%d body=%v", status, evBody)
	}

	for _, tc := range []struct {
		path string
		want string
	}{
		{"/files/" + fileID, "detail"},
		{"/", "index"},
		{"/static/detail.js", "use strict"},
	} {
		res, err := http.Get(srv.URL + tc.path)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != http.StatusOK || !bytes.Contains(data, []byte(tc.want)) {
			t.Fatalf("GET %s status=%d body=%q", tc.path, res.StatusCode, data)
		}
	}
}

func TestValidationAndNotFound(t *testing.T) {
	srv, _ := newTestServer(t)
	defer srv.Close()

	status, body := doJSON(t, http.MethodPost, srv.URL+"/api/files/missing/events", map[string]any{
		"action": "downloaded", "actor_id": "u", "occurred_at": time.Now().UTC(),
	})
	if status != http.StatusNotFound {
		t.Fatalf("missing file should be 404, got %d %v", status, body)
	}

	fileID := createFileThroughAPI(t, srv.URL)
	status, body = doJSON(t, http.MethodPost, srv.URL+"/api/files/"+fileID+"/events", map[string]any{
		"action": "moved", "actor_id": "user_owner", "occurred_at": time.Now().UTC(),
	})
	if status != http.StatusBadRequest {
		t.Fatalf("moved without to_path should be 400, got %d %v", status, body)
	}

	req, _ := http.NewRequest(http.MethodDelete,
		srv.URL+"/api/files/"+fileID+"/events/h:nope", nil)
	res, _ := http.DefaultClient.Do(req)
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("deleting unknown key should be 404, got %d", res.StatusCode)
	}
	res.Body.Close()
}
