package console

import (
	"net/http"
	"testing"
)

// TestContextRevalidationOnEveryRequest proves the server re-checks tenant
// state and admin state against the live store for every request instead of
// trusting data retained by the page.
func TestContextRevalidationOnEveryRequest(t *testing.T) {
	f := newTestFixture(t)
	token := f.login(t, "acme.admin", testPassword).Token

	// Initially the signed tenant context is valid.
	rec := f.do(t, http.MethodGet, "/api/session", token, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("initial session status = %d", rec.Code)
	}

	// Disable the bound tenant after the token was issued. The same token must
	// now fail closed and demand a freshly established context.
	if !f.store.SetTenantActive("tenant-a", false) {
		t.Fatal("tenant-a missing")
	}

	rec = f.do(t, http.MethodGet, "/api/applications", token, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("inactive-tenant request status = %d, want 401", rec.Code)
	}
	assertErrorCode(t, rec, "tenant_context_invalid")
}

// TestDisabledAdminTokenFailsClosed covers an admin being disabled while
// holding a previously valid token.
func TestDisabledAdminTokenFailsClosed(t *testing.T) {
	f := newTestFixture(t)
	token := f.login(t, "globex.admin", testPassword).Token

	admin, _ := f.store.AdminByUsername("globex.admin")
	if !f.store.SetAdminEnabled(admin.ID, false) {
		t.Fatal("globex.admin missing")
	}

	rec := f.do(t, http.MethodGet, "/api/export", token, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("disabled admin request status = %d, want 401", rec.Code)
	}
	assertErrorCode(t, rec, "admin_unavailable")
}
