package console

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

const testPassword = "Passw0rd!"

type testFixture struct {
	server *Server
	store  *Store
	issuer *TokenIssuer
}

func newTestFixture(t *testing.T) *testFixture {
	t.Helper()
	store := NewStore()
	tenants, admins, apps, users, err := DemoData(testPassword)
	if err != nil {
		t.Fatalf("DemoData: %v", err)
	}
	store.Seed(tenants, admins, apps, users)
	issuer := NewTokenIssuer([]byte("unit-test-signing-secret"), time.Hour)
	return &testFixture{server: NewServer(store, issuer), store: store, issuer: issuer}
}

func (f *testFixture) login(t *testing.T, username, password string) authResponse {
	t.Helper()
	body, _ := json.Marshal(loginRequest{Username: username, Password: password})
	rec := f.do(t, http.MethodPost, "/api/auth/login", "", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("login %s: status %d body %s", username, rec.Code, rec.Body.String())
	}
	var resp authResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode login response: %v", err)
	}
	return resp
}

func (f *testFixture) do(t *testing.T, method, target, token string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req := httptest.NewRequest(method, target, reader)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec
}

func decodeJSON[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var out T
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode response %q: %v", rec.Body.String(), err)
	}
	return out
}

func assertErrorCode(t *testing.T, rec *httptest.ResponseRecorder, wantCode string) {
	t.Helper()
	var envelope struct {
		Error apiError `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode error envelope: %v (body %s)", err, rec.Body.String())
	}
	if envelope.Error.Code != wantCode {
		t.Fatalf("error code = %q, want %q (body %s)", envelope.Error.Code, wantCode, rec.Body.String())
	}
}

func TestLoginRejectsBadCredentials(t *testing.T) {
	f := newTestFixture(t)

	body, _ := json.Marshal(loginRequest{Username: "acme.admin", Password: "wrong"})
	rec := f.do(t, http.MethodPost, "/api/auth/login", "", body)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	assertErrorCode(t, rec, "invalid_credentials")

	body, _ = json.Marshal(loginRequest{Username: "ghost", Password: testPassword})
	rec = f.do(t, http.MethodPost, "/api/auth/login", "", body)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unknown user status = %d, want 401", rec.Code)
	}

	body, _ = json.Marshal(loginRequest{Username: "inactive.admin", Password: testPassword})
	rec = f.do(t, http.MethodPost, "/api/auth/login", "", body)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("disabled admin status = %d, want 401", rec.Code)
	}
}

func TestTenantAdminApplicationsAreTenantScoped(t *testing.T) {
	f := newTestFixture(t)
	token := f.login(t, "acme.admin", testPassword).Token

	rec := f.do(t, http.MethodGet, "/api/applications", token, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Applications []ApplicationView `json:"applications"`
	}
	json.Unmarshal(rec.Body.Bytes(), &resp)

	if len(resp.Applications) != 2 {
		t.Fatalf("application count = %d, want 2", len(resp.Applications))
	}
	counts := map[string]int{}
	for _, app := range resp.Applications {
		if app.TenantID != "tenant-a" {
			t.Fatalf("leaked application from %q", app.TenantID)
		}
		counts[app.ID] = app.UserCount
	}
	if counts["app-a1"] != 2 || counts["app-a2"] != 1 {
		t.Fatalf("user counts = %v, want app-a1:2 app-a2:1", counts)
	}

	// Explicitly asking for another tenant must not widen the boundary.
	rec = f.do(t, http.MethodGet, "/api/applications?tenant_id=tenant-b", token, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-tenant query status = %d, want 403", rec.Code)
	}
	assertErrorCode(t, rec, "tenant_forbidden")
}

func TestTenantAdminUserListAndCountsAreFiltered(t *testing.T) {
	f := newTestFixture(t)
	token := f.login(t, "globex.admin", testPassword).Token

	rec := f.do(t, http.MethodGet, "/api/users", token, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	var users struct {
		Users []User `json:"users"`
	}
	json.Unmarshal(rec.Body.Bytes(), &users)
	if len(users.Users) != 2 {
		t.Fatalf("user count = %d, want 2", len(users.Users))
	}
	for _, u := range users.Users {
		if u.TenantID != "tenant-b" {
			t.Fatalf("leaked user %q from %q", u.ID, u.TenantID)
		}
	}

	rec = f.do(t, http.MethodGet, "/api/overview", token, nil)
	var overview Overview
	json.Unmarshal(rec.Body.Bytes(), &overview)
	if overview.TenantID != "tenant-b" || overview.ApplicationCount != 1 || overview.UserCount != 2 {
		t.Fatalf("overview = %+v, want tenant-b apps:1 users:2", overview)
	}
}

func TestExportIsolationForTenantAdmin(t *testing.T) {
	f := newTestFixture(t)
	token := f.login(t, "acme.admin", testPassword).Token

	rec := f.do(t, http.MethodGet, "/api/export", token, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("export status = %d", rec.Code)
	}
	if cd := rec.Header().Get("Content-Disposition"); cd == "" {
		t.Fatal("export is missing Content-Disposition attachment header")
	}
	env := decodeJSON[ExportEnvelope](t, rec)
	if env.TenantID != "tenant-a" {
		t.Fatalf("export tenant = %q, want tenant-a", env.TenantID)
	}
	if len(env.Applications) != 2 || len(env.Users) != 3 {
		t.Fatalf("export rows = apps:%d users:%d, want 2 and 3", len(env.Applications), len(env.Users))
	}
	for _, app := range env.Applications {
		if app.TenantID != "tenant-a" {
			t.Fatalf("export leaked application %q", app.ID)
		}
	}
	for _, u := range env.Users {
		if u.TenantID != "tenant-a" {
			t.Fatalf("export leaked user %q", u.ID)
		}
	}

	rec = f.do(t, http.MethodGet, "/api/export?tenant_id=tenant-b", token, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-tenant export status = %d, want 403", rec.Code)
	}
}

func TestSuperAdminKeepsCrossTenantOperations(t *testing.T) {
	f := newTestFixture(t)
	token := f.login(t, "root", testPassword).Token

	// Global view aggregates every tenant.
	rec := f.do(t, http.MethodGet, "/api/overview", token, nil)
	global := decodeJSON[Overview](t, rec)
	if global.TenantID != "" || global.ApplicationCount != 3 || global.UserCount != 5 {
		t.Fatalf("global overview = %+v, want 3 apps and 5 users", global)
	}

	// Super admin may pin the scope to one tenant.
	rec = f.do(t, http.MethodGet, "/api/applications?tenant_id=tenant-b", token, nil)
	apps := decodeJSON[struct {
		Applications []ApplicationView `json:"applications"`
	}](t, rec)
	if len(apps.Applications) != 1 || apps.Applications[0].TenantID != "tenant-b" || apps.Applications[0].UserCount != 2 {
		t.Fatalf("scoped super-admin view = %+v", apps.Applications)
	}

	rec = f.do(t, http.MethodGet, "/api/export?tenant_id=tenant-a", token, nil)
	env := decodeJSON[ExportEnvelope](t, rec)
	if env.TenantID != "tenant-a" || len(env.Users) != 3 {
		t.Fatalf("super-admin export = %+v", env)
	}

	rec = f.do(t, http.MethodGet, "/api/applications?tenant_id=missing", token, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing tenant status = %d, want 404", rec.Code)
	}
}

func TestSwitchTenantRevalidatesContext(t *testing.T) {
	f := newTestFixture(t)

	// Tenant admin cannot switch to another tenant.
	tenantToken := f.login(t, "acme.admin", testPassword).Token
	body, _ := json.Marshal(switchTenantRequest{TenantID: "tenant-b"})
	rec := f.do(t, http.MethodPost, "/api/auth/switch-tenant", tenantToken, body)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("tenant admin switch status = %d, want 403", rec.Code)
	}

	// Re-confirming the own tenant succeeds and returns a fresh token whose
	// session is derived server-side rather than from page state.
	body, _ = json.Marshal(switchTenantRequest{TenantID: "tenant-a"})
	rec = f.do(t, http.MethodPost, "/api/auth/switch-tenant", tenantToken, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("same-tenant switch status = %d body %s", rec.Code, rec.Body.String())
	}
	switched := decodeJSON[authResponse](t, rec)
	if switched.Session.TenantID != "tenant-a" {
		t.Fatalf("switched session tenant = %q", switched.Session.TenantID)
	}
	rec = f.do(t, http.MethodGet, "/api/session", switched.Token, nil)
	session := decodeJSON[Session](t, rec)
	if session.TenantID != "tenant-a" || session.Role != RoleTenantAdmin {
		t.Fatalf("session = %+v", session)
	}

	// Super admin switches into a specific tenant and the new token is pinned.
	superToken := f.login(t, "root", testPassword).Token
	body, _ = json.Marshal(switchTenantRequest{TenantID: "tenant-b"})
	rec = f.do(t, http.MethodPost, "/api/auth/switch-tenant", superToken, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("super admin switch status = %d", rec.Code)
	}
	pinned := decodeJSON[authResponse](t, rec)
	rec = f.do(t, http.MethodGet, "/api/users", pinned.Token, nil)
	users := decodeJSON[struct {
		Users []User `json:"users"`
	}](t, rec)
	if len(users.Users) != 2 {
		t.Fatalf("pinned super admin saw %d users, want 2", len(users.Users))
	}
	// The pin can still be overridden per request, including back to global.
	rec = f.do(t, http.MethodGet, "/api/users?tenant_id=tenant-a", pinned.Token, nil)
	tenantA := decodeJSON[struct {
		Users []User `json:"users"`
	}](t, rec)
	if len(tenantA.Users) != 3 {
		t.Fatalf("explicit super-admin scope saw %d users, want 3", len(tenantA.Users))
	}

	// Switching to an unknown or inactive tenant is rejected.
	body, _ = json.Marshal(switchTenantRequest{TenantID: "ghost"})
	rec = f.do(t, http.MethodPost, "/api/auth/switch-tenant", superToken, body)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown tenant switch status = %d, want 404", rec.Code)
	}
	body, _ = json.Marshal(switchTenantRequest{TenantID: "tenant-c"})
	rec = f.do(t, http.MethodPost, "/api/auth/switch-tenant", superToken, body)
	if rec.Code != http.StatusConflict {
		t.Fatalf("inactive tenant switch status = %d, want 409", rec.Code)
	}
}

func TestRequestsRequireVerifiedToken(t *testing.T) {
	f := newTestFixture(t)

	if rec := f.do(t, http.MethodGet, "/api/applications", "", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing token status = %d, want 401", rec.Code)
	}
	token := f.login(t, "acme.admin", testPassword).Token
	if rec := f.do(t, http.MethodGet, "/api/applications", token+"x", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("tampered token status = %d, want 401", rec.Code)
	}

	// A structurally valid token for a disabled admin is rejected on the live
	// per-request revalidation, not trusted from its signed payload alone.
	disabled, ok := f.store.AdminByUsername("inactive.admin")
	if !ok {
		t.Fatal("disabled admin missing from seed")
	}
	stale, err := f.issuer.Issue(disabled)
	if err != nil {
		t.Fatalf("issue stale token: %v", err)
	}
	rec := f.do(t, http.MethodGet, "/api/session", stale, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("disabled admin token status = %d, want 401", rec.Code)
	}
}
