package console

// Role identifies what an administrator account is allowed to do.
type Role string

const (
	// RoleSuperAdmin operates across every tenant.
	RoleSuperAdmin Role = "super_admin"
	// RoleTenantAdmin is bound to exactly one tenant.
	RoleTenantAdmin Role = "tenant_admin"
)

// Tenant is an isolation boundary. Every application and user belongs to one.
type Tenant struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Active bool   `json:"active"`
}

// Admin is an administrator credential record. Tenant admins carry the tenant
// they are bound to; super admins leave TenantID empty.
type Admin struct {
	ID           string `json:"id"`
	Username     string `json:"username"`
	PasswordHash []byte
	Salt         []byte
	Role         Role   `json:"role"`
	TenantID     string `json:"tenant_id,omitempty"`
	Enabled      bool   `json:"enabled"`
}

// Application belongs to a single tenant.
type Application struct {
	ID          string `json:"id"`
	TenantID    string `json:"tenant_id"`
	Name        string `json:"name"`
	Description string `json:"description"`
}

// User belongs to a single tenant and may be enrolled in an application.
type User struct {
	ID            string `json:"id"`
	TenantID      string `json:"tenant_id"`
	ApplicationID string `json:"application_id,omitempty"`
	Username      string `json:"username"`
	Email         string `json:"email"`
	Disabled      bool   `json:"disabled"`
}

// ApplicationView is the scoped representation of an application. The user
// count is always computed inside the caller's tenant boundary.
type ApplicationView struct {
	ID          string `json:"id"`
	TenantID    string `json:"tenant_id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	UserCount   int    `json:"user_count"`
}

// Overview reports counts that have already been filtered by tenant boundary.
type Overview struct {
	TenantID         string `json:"tenant_id"`
	ApplicationCount int    `json:"application_count"`
	UserCount        int    `json:"user_count"`
}

// Session describes the context carried by the verified request token.
type Session struct {
	AdminID  string `json:"admin_id"`
	Username string `json:"username"`
	Role     Role   `json:"role"`
	TenantID string `json:"tenant_id"`
}

// ExportEnvelope is the isolated export payload. Rows only contain records the
// caller is allowed to see under their resolved tenant scope.
type ExportEnvelope struct {
	Kind         string        `json:"kind"`
	TenantID     string        `json:"tenant_id"`
	Applications []Application `json:"applications"`
	Users        []User        `json:"users"`
}
