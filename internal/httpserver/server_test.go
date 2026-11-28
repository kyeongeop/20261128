package httpserver

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func newTestServer(t *testing.T) http.Handler {
	t.Helper()
	handler, err := New(t.TempDir())
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	return handler
}

func tarBody() io.Reader {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	header := &tar.Header{Name: "bin/app", Mode: 0o644, Size: 5}
	tw.WriteHeader(header)
	tw.Write([]byte("hello"))
	tw.Close()
	return &buf
}

func do(t *testing.T, handler http.Handler, method, target string, body io.Reader, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, body)
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func decode(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode %d: %v body=%s", rec.Code, err, rec.Body.String())
	}
	return out
}

func runLifecycle(t *testing.T, handler http.Handler) string {
	t.Helper()
	headers := map[string]string{
		"X-User":        "alice",
		"User-Agent":    "pkgcli/2.1",
		"Authorization": "Bearer secret-token",
	}
	upload := do(t, handler, http.MethodPost,
		"/api/packages/widget/1.0.0/upload", tarBody(), headers)
	if upload.Code != http.StatusCreated {
		t.Fatalf("upload status %d body=%s", upload.Code, upload.Body.String())
	}
	releaseID := upload.Header().Get("X-Release-Id")
	if releaseID == "" || upload.Header().Get("X-Request-Id") == "" {
		t.Fatal("upload must return correlation ids")
	}

	for _, step := range []struct {
		path string
		body string
	}{
		{"/api/packages/widget/1.0.0/sign", `{"keyId":"k1"}`},
		{"/api/packages/widget/1.0.0/quarantine", `{"reason":"malware-scan"}`},
		{"/api/packages/widget/1.0.0/unquarantine", `{}`},
		{"/api/packages/widget/1.0.0/publish", `{}`},
	} {
		rec := do(t, handler, http.MethodPost, step.path, strings.NewReader(step.body), headers)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s status %d body=%s", step.path, rec.Code, rec.Body.String())
		}
	}

	download := do(t, handler, http.MethodGet,
		"/api/packages/widget/1.0.0/download", nil, map[string]string{"X-User": "bob"})
	if download.Code != http.StatusOK {
		t.Fatalf("download status %d", download.Code)
	}
	if download.Header().Get("Content-Type") != "application/x-tar" {
		t.Fatalf("download content type %q", download.Header().Get("Content-Type"))
	}
	return releaseID
}

func TestFullLifecycleAndReleaseExpansion(t *testing.T) {
	handler := newTestServer(t)
	releaseID := runLifecycle(t, handler)

	rec := do(t, handler, http.MethodGet, "/api/audit/releases/"+releaseID, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expand status %d body=%s", rec.Code, rec.Body.String())
	}
	payload := decode(t, rec)
	events := payload["events"].([]any)
	if len(events) != 6 {
		t.Fatalf("release chain must contain 6 events, got %d", len(events))
	}
	want := []string{"upload", "sign", "quarantine", "unquarantine", "publish", "download"}
	for i, event := range events {
		row := event.(map[string]any)
		if row["action"] != want[i] {
			t.Fatalf("event %d = %v, want %s", i, row["action"], want[i])
		}
		if row["releaseId"] != releaseID {
			t.Fatal("chain event missing release id")
		}
	}
}

func TestCombinedAuditSearch(t *testing.T) {
	handler := newTestServer(t)
	runLifecycle(t, handler)

	rec := do(t, handler, http.MethodGet,
		"/api/audit/events?package=widget&version=1.0.0&user=alice"+
			"&action=upload&action=sign&client=pkgcli/2.1&limit=10", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("search status %d", rec.Code)
	}
	payload := decode(t, rec)
	events := payload["events"].([]any)
	if len(events) != 2 {
		t.Fatalf("expected upload+sign, got %d", len(events))
	}
	for _, event := range events {
		row := event.(map[string]any)
		if row["user"] != "alice" || row["package"] != "widget" {
			t.Fatalf("combined filter leaked: %+v", row)
		}
	}

	bad := do(t, handler, http.MethodGet, "/api/audit/events?action=explode", nil, nil)
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("unknown action must be rejected, got %d", bad.Code)
	}
}

func TestPagination(t *testing.T) {
	handler := newTestServer(t)
	runLifecycle(t, handler)

	first := do(t, handler, http.MethodGet, "/api/audit/events?limit=2", nil, nil)
	page := decode(t, first)
	if page["hasMore"] != true {
		t.Fatal("first page should report more data")
	}
	cursor := int64(page["nextCursor"].(float64))
	second := do(t, handler, http.MethodGet,
		"/api/audit/events?limit=2&cursor="+strconv.FormatInt(cursor, 10), nil, nil)
	page2 := decode(t, second)
	rows1 := page["events"].([]any)
	rows2 := page2["events"].([]any)
	if rows2[0].(map[string]any)["seq"].(float64) <=
		rows1[1].(map[string]any)["seq"].(float64) {
		t.Fatal("pagination must continue strictly after cursor")
	}
}

func TestExportRedactsSecretsAndKeepsOrder(t *testing.T) {
	handler := newTestServer(t)
	runLifecycle(t, handler)

	rec := do(t, handler, http.MethodGet,
		"/api/audit/export?package=widget&format=ndjson", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("export status %d", rec.Code)
	}
	body := rec.Body.String()
	if strings.Contains(body, "secret-token") {
		t.Fatal("export must hide the authorization credential")
	}
	if !strings.Contains(body, "***REDACTED***") {
		t.Fatal("redaction marker missing in export")
	}
	lines := strings.Split(strings.TrimSpace(body), "\n")
	if len(lines) != 6 {
		t.Fatalf("export should contain all 6 events in order, got %d", len(lines))
	}
	var first map[string]any
	json.Unmarshal([]byte(lines[0]), &first)
	if first["action"] != "upload" {
		t.Fatal("export order must start with the upload event")
	}

	tarRec := do(t, handler, http.MethodGet, "/api/audit/export?format=tar", nil, nil)
	if tarRec.Code != http.StatusOK ||
		!strings.HasPrefix(tarRec.Header().Get("Content-Disposition"), "attachment") {
		t.Fatalf("tar export failed: %d", tarRec.Code)
	}
	if tarRec.Body.Len() < 263 || string(tarRec.Body.Bytes()[257:262]) != "ustar" {
		t.Fatal("export is not a readable tar archive")
	}
}

func TestInvalidTarUploadRejected(t *testing.T) {
	handler := newTestServer(t)
	rec := do(t, handler, http.MethodPost,
		"/api/packages/widget/bad/upload", strings.NewReader("plain text"),
		map[string]string{"X-User": "alice"})
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("invalid tar status = %d, want 415", rec.Code)
	}
}
