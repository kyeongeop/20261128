package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func uploadThroughAPI(t *testing.T, srv *Server, name, directory, content string) SharedFile {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormFile("file", name)
	if err != nil {
		t.Fatalf("CreateFormFile: %v", err)
	}
	if _, err := io.WriteString(part, content); err != nil {
		t.Fatalf("write multipart: %v", err)
	}
	if err := writer.WriteField("directory", directory); err != nil {
		t.Fatalf("write directory: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close multipart: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/files", &body)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload status = %d, body = %s", rec.Code, rec.Body)
	}
	var file SharedFile
	if err := json.Unmarshal(rec.Body.Bytes(), &file); err != nil {
		t.Fatalf("decode upload: %v", err)
	}
	return file
}

func createShareThroughAPI(t *testing.T, srv *Server, fileID, owner, ttl string) createShareResponse {
	t.Helper()
	body := fmt.Sprintf(`{"fileId":%q,"ttl":%q}`, fileID, ttl)
	req := httptest.NewRequest(http.MethodPost, "/api/shares", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-User", owner)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create share status = %d, body = %s", rec.Code, rec.Body)
	}
	var share createShareResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &share); err != nil {
		t.Fatalf("decode share: %v", err)
	}
	return share
}

func jsonRequest(t *testing.T, srv *Server, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Admin-User", "sec-admin")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	return rec
}

func TestHTTPBatchPreviewRevokeAndAuditRetention(t *testing.T) {
	start := time.Date(2026, 11, 28, 15, 0, 0, 0, time.UTC)
	clock := &testClock{at: start}
	store, err := OpenStore(t.TempDir(), clock.Now)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	srv := NewServer(store)
	finance := uploadThroughAPI(t, srv, "budget.csv", "/finance/2026", "a,b\n1,2\n")
	hr := uploadThroughAPI(t, srv, "salaries.csv", "/hr", "private")
	aliceOne := createShareThroughAPI(t, srv, finance.ID, "alice", "7d")
	aliceTwo := createShareThroughAPI(t, srv, finance.ID, "alice", "1d")
	bob := createShareThroughAPI(t, srv, hr.ID, "bob", "7d")

	previewReq := `{"filter":{"owner":"alice","directory":"/finance","status":"active"}}`
	rec := jsonRequest(t, srv, http.MethodPost, "/api/shares/batch/preview", previewReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("preview status = %d, body = %s", rec.Code, rec.Body)
	}
	var preview RevokePreview
	if err := json.Unmarshal(rec.Body.Bytes(), &preview); err != nil {
		t.Fatalf("decode preview: %v", err)
	}
	if preview.FileCount != 1 || preview.ShareCount != 2 {
		t.Fatalf("preview = %d files/%d shares, want 1/2", preview.FileCount, preview.ShareCount)
	}

	missingReason := `{"filter":{"owner":"alice","status":"active"}}`
	rec = jsonRequest(t, srv, http.MethodPost, "/api/shares/batch/revoke", missingReason)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("missing reason status = %d, body = %s", rec.Code, rec.Body)
	}

	revokeReq := `{
		"filter":{"owner":"alice","directory":"/finance","status":"active"},
		"reason":"SEC-42 处置外链",
		"expectedFileCount":1,
		"expectedShareCount":2
	}`
	rec = jsonRequest(t, srv, http.MethodPost, "/api/shares/batch/revoke", revokeReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke status = %d, body = %s", rec.Code, rec.Body)
	}
	var result BatchRevokeResult
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode revoke result: %v", err)
	}
	if result.FileCount != 1 || result.ShareCount != 2 || result.AuditID == "" {
		t.Fatalf("unexpected revoke result: %+v", result)
	}

	for _, id := range []string{aliceOne.ID, aliceTwo.ID} {
		for _, suffix := range []string{"", "/download"} {
			req := httptest.NewRequest(http.MethodGet, "/s/"+id+suffix, nil)
			response := httptest.NewRecorder()
			srv.ServeHTTP(response, req)
			if response.Code != http.StatusGone {
				t.Fatalf("GET revoked %s%s = %d, want 410", id, suffix, response.Code)
			}
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/s/"+bob.ID, nil)
	response := httptest.NewRecorder()
	srv.ServeHTTP(response, req)
	if response.Code != http.StatusOK {
		t.Fatalf("unmatched share status = %d, want 200", response.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/shares?owner=alice&status=revoked", nil)
	response = httptest.NewRecorder()
	srv.ServeHTTP(response, req)
	if response.Code != http.StatusOK {
		t.Fatalf("list revoked status = %d", response.Code)
	}
	var list shareListResponse
	if err := json.Unmarshal(response.Body.Bytes(), &list); err != nil {
		t.Fatalf("decode shared list: %v", err)
	}
	if list.ShareCount != 2 || list.Shares[0].Status != shareStatusRevoked {
		t.Fatalf("revoked list = %+v", list)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/audits", nil)
	response = httptest.NewRecorder()
	srv.ServeHTTP(response, req)
	if response.Code != http.StatusOK {
		t.Fatalf("audit status = %d", response.Code)
	}
	var audits struct {
		Records []AuditRecord `json:"records"`
		Count   int           `json:"count"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &audits); err != nil {
		t.Fatalf("decode audits: %v", err)
	}
	if audits.Count != 1 || audits.Records[0].Reason != "SEC-42 处置外链" ||
		audits.Records[0].Actor != "sec-admin" {
		t.Fatalf("unexpected audits: %+v", audits)
	}

	for _, path := range []string{"/", "/assets/app.js", "/assets/style.css"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		response := httptest.NewRecorder()
		srv.ServeHTTP(response, req)
		if response.Code != http.StatusOK || response.Body.Len() == 0 {
			t.Fatalf("GET %s = %d, bytes = %d", path, response.Code, response.Body.Len())
		}
	}
}

func TestHTTPRejectsStalePreviewCounts(t *testing.T) {
	start := time.Date(2026, 11, 28, 16, 0, 0, 0, time.UTC)
	clock := &testClock{at: start}
	store, err := OpenStore(t.TempDir(), clock.Now)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	srv := NewServer(store)
	file := uploadThroughAPI(t, srv, "one.txt", "/shared", "one")
	_ = createShareThroughAPI(t, srv, file.ID, "alice", "7d")

	body := `{"filter":{"owner":"alice","status":"active"},"reason":"test","expectedFileCount":0,"expectedShareCount":0}`
	rec := jsonRequest(t, srv, http.MethodPost, "/api/shares/batch/revoke", body)
	if rec.Code != http.StatusConflict {
		t.Fatalf("stale preview status = %d, body = %s", rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Body.String(), "preview_stale") {
		t.Fatalf("stale response missing code: %s", rec.Body)
	}
}
