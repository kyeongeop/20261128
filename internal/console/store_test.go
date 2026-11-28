package console

import (
	"errors"
	"testing"
)

func TestResolveScopeEnforcesTenantBoundary(t *testing.T) {
	f := newTestFixture(t)

	// Tenant admin: empty request resolves to the binding; other tenants deny.
	got, err := f.store.ResolveScope(RoleTenantAdmin, "tenant-a", "")
	if err != nil || got != "tenant-a" {
		t.Fatalf("default tenant scope = %q, %v", got, err)
	}
	got, err = f.store.ResolveScope(RoleTenantAdmin, "tenant-a", "tenant-b")
	if !errors.Is(err, ErrScopeDenied) {
		t.Fatalf("cross-tenant err = %v, want ErrScopeDenied", err)
	}

	// Super admin: global by default, any active tenant explicitly.
	got, err = f.store.ResolveScope(RoleSuperAdmin, "", "")
	if err != nil || got != "" {
		t.Fatalf("super global scope = %q, %v", got, err)
	}
	got, err = f.store.ResolveScope(RoleSuperAdmin, "", "tenant-b")
	if err != nil || got != "tenant-b" {
		t.Fatalf("super explicit scope = %q, %v", got, err)
	}
	if _, err = f.store.ResolveScope(RoleSuperAdmin, "", "ghost"); !errors.Is(err, ErrTenantNotFound) {
		t.Fatalf("missing tenant err = %v, want ErrTenantNotFound", err)
	}
	if _, err = f.store.ResolveScope(RoleSuperAdmin, "", "tenant-c"); !errors.Is(err, ErrTenantInactive) {
		t.Fatalf("inactive tenant err = %v, want ErrTenantInactive", err)
	}

	// A tenant admin bound to a deactivated tenant cannot resolve any scope.
	if _, err = f.store.ResolveScope(RoleTenantAdmin, "tenant-c", "tenant-c"); !errors.Is(err, ErrTenantInactive) {
		t.Fatalf("bound inactive tenant err = %v, want ErrTenantInactive", err)
	}
}

func TestScopedReadsNeverLeakAcrossTenants(t *testing.T) {
	f := newTestFixture(t)

	appsA := f.store.ListApplications("tenant-a")
	if len(appsA) != 2 {
		t.Fatalf("tenant-a applications = %d, want 2", len(appsA))
	}
	total := 0
	for _, app := range appsA {
		if app.TenantID != "tenant-a" {
			t.Fatalf("leaked application %+v", app)
		}
		total += app.UserCount
	}
	if total != 3 {
		t.Fatalf("tenant-a user counts sum = %d, want 3", total)
	}

	appsB := f.store.ListApplications("tenant-b")
	if len(appsB) != 1 || appsB[0].UserCount != 2 {
		t.Fatalf("tenant-b applications = %+v, want one app with 2 users", appsB)
	}

	globalApps := f.store.ListApplications("")
	if len(globalApps) != 3 {
		t.Fatalf("global applications = %d, want 3", len(globalApps))
	}

	envA := f.store.Export("tenant-a")
	if len(envA.Applications) != 2 || len(envA.Users) != 3 {
		t.Fatalf("tenant-a export = apps:%d users:%d", len(envA.Applications), len(envA.Users))
	}
	envGlobal := f.store.Export("")
	if len(envGlobal.Applications) != 3 || len(envGlobal.Users) != 5 {
		t.Fatalf("global export = apps:%d users:%d", len(envGlobal.Applications), len(envGlobal.Users))
	}
}
