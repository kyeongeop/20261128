package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func requestPage(h *testHarness, count string) *httptest.ResponseRecorder {
	url := "/page?file=slides.pdf&version=7&user=alice&ttl=2m"
	if count != "" {
		url += "&thumbnails=" + count
	}
	return h.do(httptest.NewRequest(http.MethodGet, url, nil))
}

func TestPageMintsIndependentThumbnailTokens(t *testing.T) {
	h := newHarness(t)

	rec := requestPage(h, "6")
	if rec.Code != http.StatusCreated {
		t.Fatalf("page status = %d body = %s", rec.Code, rec.Body.String())
	}
	var page pageResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatalf("decode page: %v", err)
	}
	if len(page.Thumbnails) != 6 {
		t.Fatalf("thumbnail count = %d, want 6", len(page.Thumbnails))
	}

	ids := map[string]bool{}
	tokens := map[string]bool{}
	for _, tok := range page.Thumbnails {
		if tok.Purpose != PurposeThumbnail || tok.FileName != "slides.pdf" ||
			tok.Version != 7 || tok.User != "alice" {
			t.Fatalf("thumbnail token not bound correctly: %+v", tok)
		}
		if ids[tok.ID] || tokens[tok.Token] {
			t.Fatalf("duplicate thumbnail token id %q", tok.ID)
		}
		ids[tok.ID] = true
		tokens[tok.Token] = true
	}
	if page.Preview.Purpose != PurposePreview || ids[page.Preview.ID] {
		t.Fatal("preview token must be separate from thumbnail tokens")
	}

	// Simulate the browser firing all thumbnail requests in parallel. Every
	// token carries its own jti, so each request succeeds exactly once and
	// none of them is classified as a replay.
	for i, tok := range page.Thumbnails {
		req := httptest.NewRequest(http.MethodGet, "/thumbnail?token="+tok.Token+"&index="+string(rune('0'+i)), nil)
		got := h.do(req)
		if got.Code != http.StatusOK {
			t.Fatalf("thumbnail %d first request status = %d body = %s", i, got.Code, got.Body.String())
		}
	}

	// Replaying any already-consumed thumbnail token must still be rejected.
	for i, tok := range page.Thumbnails {
		got := h.do(httptest.NewRequest(http.MethodGet, "/thumbnail?token="+tok.Token, nil))
		if got.Code != http.StatusUnauthorized {
			t.Fatalf("thumbnail %d replay status = %d, want 401", i, got.Code)
		}
	}
}

func TestPageDefaultsAndBadCount(t *testing.T) {
	h := newHarness(t)

	rec := requestPage(h, "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("default page status = %d", rec.Code)
	}
	var page pageResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatalf("decode page: %v", err)
	}
	if len(page.Thumbnails) != 8 {
		t.Fatalf("default thumbnail count = %d, want 8", len(page.Thumbnails))
	}

	for _, bad := range []string{"0", "-1", "65", "abc"} {
		if rec := requestPage(h, bad); rec.Code != http.StatusBadRequest {
			t.Fatalf("thumbnails=%s status = %d, want 400", bad, rec.Code)
		}
	}
}

func TestPreviewTokenWorksWithRealFileAndPersistedStore(t *testing.T) {
	h := newHarness(t)
	path := filepath.Join(h.files, "notes.md")
	if err := os.WriteFile(path, []byte("# notes\n"), 0o644); err != nil {
		t.Fatalf("write file: %v", err)
	}
	pageRec := h.do(httptest.NewRequest(http.MethodGet,
		"/page?file=notes.md&version=1&user=carol", nil))
	var page pageResponse
	if err := json.Unmarshal(pageRec.Body.Bytes(), &page); err != nil {
		t.Fatalf("decode page: %v", err)
	}

	rec := h.do(httptest.NewRequest(http.MethodGet, "/preview?token="+page.Preview.Token, nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "# notes\n" {
		t.Fatalf("preview via page token: status = %d body = %q", rec.Code, rec.Body.String())
	}

	rec = h.do(httptest.NewRequest(http.MethodGet, "/preview?token="+page.Preview.Token, nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("preview replay status = %d, want 401", rec.Code)
	}

	if info, err := os.Stat(filepath.Join(filepath.Dir(h.store.path), "tokens.json")); err != nil || info.Size() == 0 {
		t.Fatalf("token store file missing or empty: %v", err)
	}
}

func TestHealthEndpoint(t *testing.T) {
	h := newHarness(t)
	rec := h.do(httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("health status = %d", rec.Code)
	}
}
