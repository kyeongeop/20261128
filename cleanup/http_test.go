package cleanup

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestHTTPPreviewExecuteAndManifest(t *testing.T) {
	root := t.TempDir()
	permissions := []Permission{
		{ID: "p-delete", UserID: "u-1", Path: "gone.txt", Kind: KindFile},
		{ID: "p-valid", UserID: "u-1", Path: "kept.txt", Kind: KindFile},
	}
	writeTestFile(t, filepath.Join(root, "kept.txt"), "kept")
	engine, _ := newTestEngine(t, root, permissions, []User{{ID: "u-1", Status: UserActive}})
	handler := NewHandlerWithLogger(engine, log.New(io.Discard, "", 0))

	previewResponse := requestJSON(t, handler, http.MethodPost, "/api/v1/cleanup/previews", nil)
	if previewResponse.Code != http.StatusCreated {
		t.Fatalf("preview status = %d body=%s", previewResponse.Code, previewResponse.Body)
	}
	var preview Preview
	decodeResponse(t, previewResponse, &preview)
	if preview.Total != 2 || preview.Executable != 1 {
		t.Fatalf("preview = %+v", preview)
	}
	getPreviewResponse := requestJSON(t, handler, http.MethodGet, "/api/v1/cleanup/previews/"+preview.ID, nil)
	if getPreviewResponse.Code != http.StatusOK {
		t.Fatalf("get preview status = %d body=%s", getPreviewResponse.Code, getPreviewResponse.Body)
	}

	executeResponse := requestJSON(t, handler, http.MethodPost, "/api/v1/cleanup/execute", map[string]any{
		"preview_id": preview.ID,
		"batch_size": 10,
	})
	if executeResponse.Code != http.StatusCreated {
		t.Fatalf("execute status = %d body=%s", executeResponse.Code, executeResponse.Body)
	}
	var execution ExecutionResult
	decodeResponse(t, executeResponse, &execution)
	if execution.Job.Status != JobCompleted {
		t.Fatalf("job = %+v", execution.Job)
	}
	if len(execution.Manifest.Changes) != 1 || execution.Manifest.Changes[0].Status != ChangeApplied {
		t.Fatalf("manifest = %+v", execution.Manifest)
	}

	jobPath := "/api/v1/cleanup/executions/" + execution.Job.ID
	getResponse := requestJSON(t, handler, http.MethodGet, jobPath, nil)
	if getResponse.Code != http.StatusOK {
		t.Fatalf("get status = %d body=%s", getResponse.Code, getResponse.Body)
	}

	manifestResponse := requestJSON(t, handler, http.MethodGet, jobPath+"/manifest", nil)
	if manifestResponse.Code != http.StatusOK {
		t.Fatalf("manifest status = %d body=%s", manifestResponse.Code, manifestResponse.Body)
	}
	var manifest Manifest
	decodeResponse(t, manifestResponse, &manifest)
	if manifest.JobID != execution.Job.ID || len(manifest.Changes) != 1 {
		t.Fatalf("manifest = %+v", manifest)
	}

	resumeResponse := requestJSON(t, handler, http.MethodPost, jobPath+"/resume", map[string]any{})
	if resumeResponse.Code != http.StatusOK {
		t.Fatalf("completed resume status = %d body=%s", resumeResponse.Code, resumeResponse.Body)
	}
}

func TestHTTPErrors(t *testing.T) {
	root := t.TempDir()
	engine, _ := newTestEngine(t, root, nil, []User{{ID: "u-1", Status: UserActive}})
	handler := NewHandlerWithLogger(engine, log.New(io.Discard, "", 0))

	missing := requestJSON(t, handler, http.MethodPost, "/api/v1/cleanup/executions", map[string]any{
		"preview_id": "preview_missing",
	})
	if missing.Code != http.StatusNotFound {
		t.Fatalf("missing preview status = %d body=%s", missing.Code, missing.Body)
	}

	invalid := requestJSON(t, handler, http.MethodPost, "/api/v1/cleanup/executions", map[string]any{
		"unknown": true,
	})
	if invalid.Code != http.StatusBadRequest {
		t.Fatalf("invalid body status = %d body=%s", invalid.Code, invalid.Body)
	}

	health := requestJSON(t, handler, http.MethodGet, "/healthz", nil)
	if health.Code != http.StatusOK {
		t.Fatalf("health status = %d", health.Code)
	}
}

func requestJSON(t *testing.T, handler http.Handler, method, target string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(data)
	}
	request := httptest.NewRequest(method, target, reader)
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func decodeResponse(t *testing.T, response *httptest.ResponseRecorder, target any) {
	t.Helper()
	if response.Header().Get("Content-Type") != "application/json; charset=utf-8" {
		t.Fatalf("content type = %q", response.Header().Get("Content-Type"))
	}
	if err := json.Unmarshal(response.Body.Bytes(), target); err != nil {
		t.Fatalf("decode response: %v body=%s", err, response.Body)
	}
}
