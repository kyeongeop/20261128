package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

type testHarness struct {
	t       *testing.T
	server  *Server
	handler http.Handler
	now     time.Time
	store   *FileStore
	files   string
}

func newHarness(t *testing.T) *testHarness {
	t.Helper()
	dir := t.TempDir()
	filesDir := filepath.Join(dir, "files")
	if err := os.MkdirAll(filesDir, 0o755); err != nil {
		t.Fatalf("mkdir files: %v", err)
	}
	secret := bytes.Repeat([]byte{7}, 32)
	signer, err := NewSigner(secret)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	store, err := NewFileStore(filepath.Join(dir, "tokens.json"))
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	now := time.Unix(1_700_000_000, 0)
	store.now = func() time.Time { return now }
	server := NewServer(signer, store, filesDir)
	server.now = func() time.Time { return now }
	return &testHarness{
		t:       t,
		server:  server,
		handler: server.Routes(),
		now:     now,
		store:   store,
		files:   filesDir,
	}
}

func (h *testHarness) do(req *http.Request) *httptest.ResponseRecorder {
	h.t.Helper()
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	return rec
}

func (h *testHarness) issueToken(body issueRequest) tokenResponse {
	h.t.Helper()
	raw, _ := json.Marshal(body)
	rec := h.do(httptest.NewRequest(http.MethodPost, "/tokens", bytes.NewReader(raw)))
	if rec.Code != http.StatusCreated {
		h.t.Fatalf("issue token status = %d body = %s", rec.Code, rec.Body.String())
	}
	var resp tokenResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		h.t.Fatalf("decode token response: %v", err)
	}
	return resp
}

func TestIssueEndpointValidation(t *testing.T) {
	h := newHarness(t)

	rec := h.do(httptest.NewRequest(http.MethodPost, "/tokens", bytes.NewReader([]byte("{not-json"))))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad JSON status = %d, want 400", rec.Code)
	}

	bad := issueRequest{FileName: "a.txt", Version: 1, User: "u", Purpose: Purpose("download")}
	raw, _ := json.Marshal(bad)
	rec = h.do(httptest.NewRequest(http.MethodPost, "/tokens", bytes.NewReader(raw)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad purpose status = %d, want 400", rec.Code)
	}

	ok := h.issueToken(issueRequest{
		FileName: "a.txt", Version: 1, User: "alice", Purpose: PurposePreview, TTL: "90s",
	})
	if ok.Token == "" || ok.ID == "" || ok.ExpiresAt == "" {
		t.Fatalf("incomplete token response: %+v", ok)
	}
	wantExpiry := h.now.Add(90 * time.Second).UTC().Format(time.RFC3339)
	if ok.ExpiresAt != wantExpiry {
		t.Fatalf("expiry = %q, want %q", ok.ExpiresAt, wantExpiry)
	}
}

func TestPreviewServesFileExactlyOnce(t *testing.T) {
	h := newHarness(t)
	content := []byte("quarterly figures\n")
	if err := os.WriteFile(filepath.Join(h.files, "report.txt"), content, 0o644); err != nil {
		t.Fatalf("write file: %v", err)
	}
	tok := h.issueToken(issueRequest{
		FileName: "report.txt", Version: 4, User: "alice", Purpose: PurposePreview,
	})

	rec := h.do(httptest.NewRequest(http.MethodGet, "/preview?token="+tok.Token, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("first preview status = %d body = %s", rec.Code, rec.Body.String())
	}
	if rec.Body.String() != string(content) {
		t.Fatalf("preview body = %q, want %q", rec.Body.String(), content)
	}
	if rec.Header().Get("X-Preview-User") != "alice" {
		t.Fatalf("missing user header: %v", rec.Header())
	}

	rec = h.do(httptest.NewRequest(http.MethodGet, "/preview?token="+tok.Token, nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("replayed preview status = %d, want 401", rec.Code)
	}
}

func TestPreviewRejectsMissingInvalidAndExpiredToken(t *testing.T) {
	h := newHarness(t)

	rec := h.do(httptest.NewRequest(http.MethodGet, "/preview", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing token status = %d, want 401", rec.Code)
	}

	tok := h.issueToken(issueRequest{
		FileName: "a.txt", Version: 1, User: "alice", Purpose: PurposePreview, TTL: "1s",
	})
	rec = h.do(httptest.NewRequest(http.MethodGet, "/preview?token="+tok.Token+"tampered", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("invalid signature status = %d, want 401", rec.Code)
	}

	h.now = h.now.Add(2 * time.Second)
	h.server.now = func() time.Time { return h.now }
	h.store.now = func() time.Time { return h.now }
	rec = h.do(httptest.NewRequest(http.MethodGet, "/preview?token="+tok.Token, nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expired token status = %d, want 401", rec.Code)
	}

	rec = h.do(httptest.NewRequest(http.MethodGet, "/preview?token="+tok.Token, nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expired token reuse status = %d, still want 401", rec.Code)
	}
}

func TestPurposeBindingPreventsCrossEndpointUse(t *testing.T) {
	h := newHarness(t)
	tok := h.issueToken(issueRequest{
		FileName: "a.txt", Version: 1, User: "alice", Purpose: PurposePreview,
	})
	rec := h.do(httptest.NewRequest(http.MethodGet, "/thumbnail?token="+tok.Token, nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("preview token on thumbnail status = %d, want 403", rec.Code)
	}
	if !h.store.Used(tok.ID) {
		t.Fatal("rejected cross-purpose attempt must still consume the token")
	}
}

func TestPathTraversalIsBlocked(t *testing.T) {
	h := newHarness(t)
	tok := h.issueToken(issueRequest{
		FileName: "../../etc/passwd", Version: 1, User: "mallory", Purpose: PurposePreview,
	})
	rec := h.do(httptest.NewRequest(http.MethodGet, "/preview?token="+tok.Token, nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("traversal status = %d, want 404", rec.Code)
	}

	absolute := h.issueToken(issueRequest{
		FileName: "/etc/passwd", Version: 1, User: "mallory", Purpose: PurposePreview,
	})
	rec = h.do(httptest.NewRequest(http.MethodGet, "/preview?token="+absolute.Token, nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("absolute path status = %d, want 404", rec.Code)
	}
}

func TestConcurrentRequestsSameTokenHaveOneWinner(t *testing.T) {
	h := newHarness(t)
	tok := h.issueToken(issueRequest{
		FileName: "race.txt", Version: 1, User: "alice", Purpose: PurposeThumbnail,
	})

	const workers = 24
	var wg sync.WaitGroup
	statuses := make(chan int, workers)
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			rec := h.do(httptest.NewRequest(http.MethodGet, "/thumbnail?token="+tok.Token+"&index=0", nil))
			statuses <- rec.Code
		}()
	}
	close(start)
	wg.Wait()
	close(statuses)

	var ok, rejected int
	for code := range statuses {
		switch code {
		case http.StatusOK:
			ok++
		case http.StatusUnauthorized:
			rejected++
		default:
			t.Fatalf("unexpected status %d", code)
		}
	}
	if ok != 1 || rejected != workers-1 {
		t.Fatalf("ok = %d, rejected = %d; want 1 and %d", ok, rejected, workers-1)
	}
}
