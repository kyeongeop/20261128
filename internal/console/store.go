package console

import (
	"errors"
	"sort"
	"sync"
)

var (
	// ErrTenantNotFound is returned when a scope references a missing tenant.
	ErrTenantNotFound = errors.New("tenant not found")
	// ErrTenantInactive is returned when a scope references a disabled tenant.
	ErrTenantInactive = errors.New("tenant is inactive")
	// ErrScopeDenied is returned when a tenant admin reaches outside its tenant.
	ErrScopeDenied = errors.New("tenant access denied")
)

// Store is the in-memory data backend. All reads that return tenant-owned data
// go through a tenant scope so callers cannot bypass the boundary.
type Store struct {
	mu           sync.RWMutex
	tenants      map[string]*Tenant
	admins       map[string]*Admin
	adminByLogin map[string]string
	applications map[string]*Application
	users        map[string]*User
}

// NewStore creates an empty store.
func NewStore() *Store {
	return &Store{
		tenants:      map[string]*Tenant{},
		admins:       map[string]*Admin{},
		adminByLogin: map[string]string{},
		applications: map[string]*Application{},
		users:        map[string]*User{},
	}
}

// Seed replaces the whole dataset. Test fixtures and demo data use this entry.
func (s *Store) Seed(tenants []Tenant, admins []Admin, apps []Application, users []User) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.tenants = make(map[string]*Tenant, len(tenants))
	for i := range tenants {
		t := tenants[i]
		s.tenants[t.ID] = &t
	}
	s.admins = make(map[string]*Admin, len(admins))
	s.adminByLogin = make(map[string]string, len(admins))
	for i := range admins {
		a := admins[i]
		s.admins[a.ID] = &a
		login := a.Username
		s.adminByLogin[login] = a.ID
	}
	s.applications = make(map[string]*Application, len(apps))
	for i := range apps {
		a := apps[i]
		s.applications[a.ID] = &a
	}
	s.users = make(map[string]*User, len(users))
	for i := range users {
		u := users[i]
		s.users[u.ID] = &u
	}
}

// Tenant returns a copy of the tenant record.
func (s *Store) Tenant(id string) (Tenant, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.tenants[id]
	if !ok {
		return Tenant{}, false
	}
	return *t, true
}

// SetTenantActive flips a tenant's active flag. Revalidation on subsequent
// requests then rejects tokens pinned to that tenant.
func (s *Store) SetTenantActive(id string, active bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tenants[id]
	if !ok {
		return false
	}
	t.Active = active
	return true
}

// SetAdminEnabled flips an admin's enabled flag.
func (s *Store) SetAdminEnabled(id string, enabled bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.admins[id]
	if !ok {
		return false
	}
	a.Enabled = enabled
	return true
}

// ListTenants returns all tenants ordered by ID.
func (s *Store) ListTenants() []Tenant {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Tenant, 0, len(s.tenants))
	for _, t := range s.tenants {
		out = append(out, *t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// AdminByUsername returns a copy of the admin record for credential checks.
func (s *Store) AdminByUsername(username string) (Admin, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.adminByLogin[username]
	if !ok {
		return Admin{}, false
	}
	return *s.admins[id], true
}

// AdminByID returns a copy of the admin record for per-request revalidation.
func (s *Store) AdminByID(id string) (Admin, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.admins[id]
	if !ok {
		return Admin{}, false
	}
	return *a, true
}

// ResolveScope turns a request into the tenant it may read.
//
// Super admins may pass an empty tenant for the global view or any existing
// active tenant. Tenant admins are pinned to their own tenant: an empty request
// resolves to it, while any other value is rejected. The check runs on every
// request against the live store, never on page state.
func (s *Store) ResolveScope(role Role, boundTenant, requested string) (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if role == RoleSuperAdmin {
		if requested == "" {
			return "", nil
		}
		t, ok := s.tenants[requested]
		if !ok {
			return "", ErrTenantNotFound
		}
		if !t.Active {
			return "", ErrTenantInactive
		}
		return requested, nil
	}

	if requested != "" && requested != boundTenant {
		return "", ErrScopeDenied
	}
	t, ok := s.tenants[boundTenant]
	if !ok {
		return "", ErrTenantNotFound
	}
	if !t.Active {
		return "", ErrTenantInactive
	}
	return boundTenant, nil
}

// ListApplications returns applications visible in the scope. An empty tenant
// means the global super-admin scope. User counts are computed from users that
// pass the same tenant filter, so counts never leak other tenants.
func (s *Store) ListApplications(tenantID string) []ApplicationView {
	s.mu.RLock()
	defer s.mu.RUnlock()

	counts := map[string]int{}
	for _, u := range s.users {
		if tenantID != "" && u.TenantID != tenantID {
			continue
		}
		if u.ApplicationID != "" {
			counts[u.ApplicationID]++
		}
	}

	out := make([]ApplicationView, 0)
	for _, a := range s.applications {
		if tenantID != "" && a.TenantID != tenantID {
			continue
		}
		out = append(out, ApplicationView{
			ID:          a.ID,
			TenantID:    a.TenantID,
			Name:        a.Name,
			Description: a.Description,
			UserCount:   counts[a.ID],
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// ListUsers returns users visible in the scope.
func (s *Store) ListUsers(tenantID string) []User {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]User, 0)
	for _, u := range s.users {
		if tenantID != "" && u.TenantID != tenantID {
			continue
		}
		out = append(out, *u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Overview returns scoped aggregate counts.
func (s *Store) Overview(tenantID string) Overview {
	s.mu.RLock()
	defer s.mu.RUnlock()

	ov := Overview{TenantID: tenantID}
	for _, a := range s.applications {
		if tenantID == "" || a.TenantID == tenantID {
			ov.ApplicationCount++
		}
	}
	for _, u := range s.users {
		if tenantID == "" || u.TenantID == tenantID {
			ov.UserCount++
		}
	}
	return ov
}

// Export builds a payload containing only records visible in the scope.
func (s *Store) Export(tenantID string) ExportEnvelope {
	s.mu.RLock()
	defer s.mu.RUnlock()

	env := ExportEnvelope{
		Kind:         "tenant_export",
		TenantID:     tenantID,
		Applications: []Application{},
		Users:        []User{},
	}
	for _, a := range s.applications {
		if tenantID == "" || a.TenantID == tenantID {
			env.Applications = append(env.Applications, *a)
		}
	}
	sort.Slice(env.Applications, func(i, j int) bool {
		return env.Applications[i].ID < env.Applications[j].ID
	})
	for _, u := range s.users {
		if tenantID == "" || u.TenantID == tenantID {
			env.Users = append(env.Users, *u)
		}
	}
	sort.Slice(env.Users, func(i, j int) bool { return env.Users[i].ID < env.Users[j].ID })
	return env
}
