package httpapi

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"pkgrepo/internal/service"
)

func testServer(t *testing.T, cooldown time.Duration) (http.Handler, *service.Service, *time.Time) {
	t.Helper()
	now := time.Date(2026, 11, 28, 8, 0, 0, 0, time.UTC)
	svc, err := service.New(filepath.Join(t.TempDir(), "repo"), service.Config{
		Cooldown: cooldown,
		Now:      func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	tokens := TokenConfig{
		"tok-alice": {User: "alice", Role: RoleMaintainer},
		"tok-bob":   {User: "bob", Role: RoleMaintainer},
		"tok-carol": {User: "carol", Role: RoleAdmin},
	}
	return NewRouter(svc, tokens), svc, &now
}

func tarBody() io.Reader {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	_ = tw.WriteHeader(&tar.Header{Name: "f.txt", Mode: 0o644, Size: 5})
	_, _ = tw.Write([]byte("hello"))
	_ = tw.Close()
	return &buf
}

func do(t *testing.T, h http.Handler, method, path, token string, body io.Reader) (*http.Response, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(method, path, body)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	res := rec.Result()
	var decoded map[string]any
	raw, _ := io.ReadAll(res.Body)
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &decoded)
	}
	return res, decoded
}

func TestAuthRequired(t *testing.T) {
	h, _, _ := testServer(t, time.Hour)
	res, _ := do(t, h, http.MethodGet, "/packages", "", nil)
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("want 401, got %d", res.StatusCode)
	}
}

func TestFullCoolingOffFlowOverHTTP(t *testing.T) {
	h, _, now := testServer(t, time.Hour)

	// 1. Upload as maintainer.
	req := httptest.NewRequest(http.MethodPut, "/packages/lib/1.0.0", tarBody())
	req.Header.Set("Authorization", "Bearer tok-alice")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload status = %d body=%s", rec.Code, rec.Body.String())
	}

	// 2. A pipeline downloads and registers a build using the package.
	res, _ := do(t, h, http.MethodGet, "/packages/lib/1.0.0/download", "tok-bob", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("download = %d", res.StatusCode)
	}
	res, body := do(t, h, http.MethodPost, "/builds", "tok-bob",
		bytes.NewReader([]byte(`{"uses":[{"name":"lib","version":"1.0.0"}]}`)))
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("register build = %d", res.StatusCode)
	}
	buildID := body["id"].(string)

	// 3. Maintainer requests deletion: package enters pending_delete.
	res, body = do(t, h, http.MethodPost, "/delete-requests", "tok-alice",
		bytes.NewReader([]byte(`{"name":"lib","version":"1.0.0"}`)))
	if res.StatusCode != http.StatusAccepted {
		t.Fatalf("request deletion = %d body=%v", res.StatusCode, body)
	}
	dreq := body["delete_request"].(map[string]any)
	reqID := dreq["id"].(string)
	if dreq["stage"] != "pending" {
		t.Fatalf("stage = %v", dreq["stage"])
	}
	impact := body["impact"].(map[string]any)
	if len(impact["downloads"].([]any)) != 1 || len(impact["builds"].([]any)) != 1 {
		t.Fatalf("impact = %v", impact)
	}

	// 4. Download still works while pending.
	res, _ = do(t, h, http.MethodGet, "/packages/lib/1.0.0/download", "tok-bob", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("pending download = %d", res.StatusCode)
	}

	// 5. A regular maintainer cannot confirm; and confirming before
	// expiry fails even for the admin.
	res, _ = do(t, h, http.MethodPost, "/delete-requests/"+reqID+"/confirm", "tok-bob", nil)
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("maintainer confirm = %d", res.StatusCode)
	}
	res, body = do(t, h, http.MethodPost, "/delete-requests/"+reqID+"/confirm", "tok-carol", nil)
	if res.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("early confirm = %d body=%v", res.StatusCode, body)
	}

	// 6. Time passes: the referenced build now blocks completion.
	*now = now.Add(2 * time.Hour)
	res, body = do(t, h, http.MethodPost, "/delete-requests/"+reqID+"/confirm", "tok-carol", nil)
	if res.StatusCode != http.StatusConflict || body["referenced_by"] == nil {
		t.Fatalf("referenced confirm = %d body=%v", res.StatusCode, body)
	}

	// 7. Same-account confirmation is rejected after the build finishes.
	do(t, h, http.MethodPost, "/builds/"+buildID+"/finish", "tok-bob",
		bytes.NewReader([]byte(`{"state":"succeeded"}`)))
	res, _ = do(t, h, http.MethodPost, "/delete-requests/"+reqID+"/confirm", "tok-alice", nil)
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("self confirm = %d", res.StatusCode)
	}

	// 8. A different admin confirms once nothing references the package.
	res, body = do(t, h, http.MethodPost, "/delete-requests/"+reqID+"/confirm", "tok-carol", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("confirm = %d body=%v", res.StatusCode, body)
	}
	if body["delete_request"].(map[string]any)["stage"] != "confirmed" {
		t.Fatalf("final stage = %v", body)
	}
	res, _ = do(t, h, http.MethodGet, "/packages/lib/1.0.0", "tok-bob", nil)
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("deleted package fetch = %d", res.StatusCode)
	}
}

func TestWithdrawRestoresPackage(t *testing.T) {
	h, _, _ := testServer(t, time.Hour)

	req := httptest.NewRequest(http.MethodPut, "/packages/lib/9.0.0", tarBody())
	req.Header.Set("Authorization", "Bearer tok-alice")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload = %d", rec.Code)
	}

	_, body := do(t, h, http.MethodPost, "/delete-requests", "tok-alice",
		bytes.NewReader([]byte(`{"name":"lib","version":"9.0.0"}`)))
	reqID := body["delete_request"].(map[string]any)["id"].(string)

	res, body := do(t, h, http.MethodPost, "/delete-requests/"+reqID+"/withdraw", "tok-alice", nil)
	if res.StatusCode != http.StatusOK || body["stage"] != "withdrawn" {
		t.Fatalf("withdraw = %d body=%v", res.StatusCode, body)
	}
	res, _ = do(t, h, http.MethodGet, "/packages/lib/9.0.0", "tok-bob", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("package not restored after withdraw: %d", res.StatusCode)
	}
}
