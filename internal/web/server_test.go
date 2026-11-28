package web

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"recovery-console/internal/security"
	"recovery-console/internal/service"
	"recovery-console/internal/store"
)

func newTestServer(t *testing.T) (http.Handler, *service.Service) {
	t.Helper()
	var key security.MasterKey
	st, err := store.Open(filepath.Join(t.TempDir(), "data.json"))
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	svc := &service.Service{Store: st, Key: key, CodesPerBatch: 3}
	must(t, svc.CreateUser("admin", "Admin", "admin-pw", true))
	must(t, svc.CreateUser("alice", "Alice", "alice-pw", false))
	handler, err := NewServer(svc, Config{SessionTTL: time.Hour})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	return handler, svc
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func login(t *testing.T, h http.Handler, username, password string) []*http.Cookie {
	t.Helper()
	form := url.Values{"username": {username}, "password": {password}}
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("login %s: status %d", username, rec.Code)
	}
	return rec.Result().Cookies()
}

func authedRequest(t *testing.T, h http.Handler, method, target string, cookies []*http.Cookie, body io.Reader) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, body)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestOwnerFlowRotateDownloadRedeem(t *testing.T) {
	h, _ := newTestServer(t)
	cookies := login(t, h, "alice", "alice-pw")

	// Rotation returns a plaintext file attachment exactly once.
	rec := authedRequest(t, h, http.MethodPost, "/recovery/rotate", cookies, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("rotate status = %d", rec.Code)
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, "attachment") {
		t.Fatalf("rotate must be a file download, got %q", cd)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "Account recovery codes for alice") {
		t.Fatalf("download body missing header:\n%s", body)
	}

	// Download page exposes generation time and remaining count, no codes.
	rec = authedRequest(t, h, http.MethodGet, "/recovery/download", cookies, nil)
	page := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(page, "Remaining unused codes") {
		t.Fatalf("download page missing metadata, status %d", rec.Code)
	}
	if strings.Contains(page, "ABCD") || regexpCode(page) {
		t.Fatal("plaintext code must not be rendered into HTML")
	}

	// File download remains available and carries the same codes.
	rec = authedRequest(t, h, http.MethodGet, "/recovery/download/file", cookies, nil)
	if rec.Code != http.StatusOK || rec.Body.String() != body {
		t.Fatalf("re-download mismatch, status %d", rec.Code)
	}

	// Extract one code and redeem it via the public, unauthenticated API.
	code := firstCode(t, body)
	apiReq := httptest.NewRequest(http.MethodPost, "/api/v1/recovery/redeem",
		strings.NewReader(`{"username":"alice","code":"`+code+`"}`))
	apiReq.Header.Set("Content-Type", "application/json")
	apiRec := httptest.NewRecorder()
	h.ServeHTTP(apiRec, apiReq)
	if apiRec.Code != http.StatusOK {
		t.Fatalf("redeem status = %d body=%s", apiRec.Code, apiRec.Body.String())
	}
	var resp map[string]any
	must(t, json.Unmarshal(apiRec.Body.Bytes(), &resp))
	if resp["remaining"].(float64) != 2 {
		t.Fatalf("remaining after redeem = %v", resp["remaining"])
	}

	// Second attempt with the same code is rejected.
	apiReq2 := httptest.NewRequest(http.MethodPost, "/api/v1/recovery/redeem",
		strings.NewReader(`{"username":"alice","code":"`+code+`"}`))
	apiReq2.Header.Set("Content-Type", "application/json")
	apiRec2 := httptest.NewRecorder()
	h.ServeHTTP(apiRec2, apiReq2)
	if apiRec2.Code != http.StatusUnauthorized {
		t.Fatalf("reuse status = %d, want 401", apiRec2.Code)
	}
}

func TestAdminCannotReadPlaintextAndRotationRevokes(t *testing.T) {
	h, svc := newTestServer(t)
	aliceCookies := login(t, h, "alice", "alice-pw")
	rotated, err := svc.Rotate("alice")
	must(t, err)

	adminCookies := login(t, h, "admin", "admin-pw")

	// Admin API returns metadata only: no codes field anywhere.
	rec := authedRequest(t, h, http.MethodPost, "/admin/users/alice/rotate", adminCookies, nil)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("admin form rotate status = %d", rec.Code)
	}

	apiReq := httptest.NewRequest(http.MethodPost, "/api/v1/admin/users/alice/rotate", nil)
	for _, c := range adminCookies {
		apiReq.AddCookie(c)
	}
	apiRec := httptest.NewRecorder()
	h.ServeHTTP(apiRec, apiReq)
	if apiRec.Code != http.StatusCreated {
		t.Fatalf("admin api rotate status = %d", apiRec.Code)
	}
	var adminResp map[string]any
	must(t, json.Unmarshal(apiRec.Body.Bytes(), &adminResp))
	if _, hasCodes := adminResp["codes"]; hasCodes {
		t.Fatalf("admin response must not contain a codes field: %s", apiRec.Body.String())
	}

	// The download endpoint has no "target user" parameter, so an admin
	// session can only ever request their own batch; alice's codes are not
	// reachable. The admin account has no batch and gets a 404.
	rec = authedRequest(t, h, http.MethodGet, "/api/v1/recovery/download", adminCookies, nil)
	if rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), "alice") {
		t.Fatalf("admin must not reach alice codes: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Old code is revoked after admin-triggered rotation.
	if _, err := svc.Redeem("alice", rotated.Codes[0]); err == nil {
		t.Fatal("old code accepted after admin rotation")
	}

	// Unauthenticated access is redirected / rejected.
	rec = authedRequest(t, h, http.MethodGet, "/console", nil, nil)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("unauthenticated console status = %d, want redirect", rec.Code)
	}
	rec = authedRequest(t, h, http.MethodGet, "/api/v1/recovery/metadata", nil, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated api status = %d", rec.Code)
	}

	// Owner cannot reach admin endpoints.
	rec = authedRequest(t, h, http.MethodGet, "/admin", aliceCookies, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("owner admin access status = %d, want 403", rec.Code)
	}
}

func firstCode(t *testing.T, body string) string {
	t.Helper()
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if i := strings.IndexByte(line, '.'); i >= 1 && i < 4 {
			candidate := strings.TrimSpace(line[i+1:])
			if len(candidate) == 19 && strings.Count(candidate, "-") == 3 {
				return candidate
			}
		}
	}
	t.Fatalf("no code found in body:\n%s", body)
	return ""
}

func regexpCode(page string) bool {
	// Lightweight stand-in: the grouped pattern is four blocks of four
	// alphanumerics separated by dashes.
	for _, line := range strings.Fields(page) {
		if strings.Count(line, "-") == 3 && len(line) == 19 {
			return true
		}
	}
	return false
}
