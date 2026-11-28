package console

// DemoData builds two active tenants with overlapping-looking application and
// user identifiers so tests can prove tenant A never observes tenant B rows.
func DemoData(adminPassword string) (tenants []Tenant, admins []Admin, apps []Application, users []User, err error) {
	tenants = []Tenant{
		{ID: "tenant-a", Name: "Acme", Active: true},
		{ID: "tenant-b", Name: "Globex", Active: true},
		{ID: "tenant-c", Name: "Inactive Co", Active: false},
	}

	mkAdmin := func(id, username string, role Role, tenantID string) (Admin, error) {
		salt, hash, err := NewPassword(adminPassword)
		if err != nil {
			return Admin{}, err
		}
		return Admin{
			ID:           id,
			Username:     username,
			PasswordHash: hash,
			Salt:         salt,
			Role:         role,
			TenantID:     tenantID,
			Enabled:      true,
		}, nil
	}

	super, err := mkAdmin("admin-root", "root", RoleSuperAdmin, "")
	if err != nil {
		return nil, nil, nil, nil, err
	}
	adminA, err := mkAdmin("admin-a", "acme.admin", RoleTenantAdmin, "tenant-a")
	if err != nil {
		return nil, nil, nil, nil, err
	}
	adminB, err := mkAdmin("admin-b", "globex.admin", RoleTenantAdmin, "tenant-b")
	if err != nil {
		return nil, nil, nil, nil, err
	}
	disabledC, err := mkAdmin("admin-c", "inactive.admin", RoleTenantAdmin, "tenant-c")
	if err != nil {
		return nil, nil, nil, nil, err
	}
	disabledC.Enabled = false
	admins = []Admin{super, adminA, adminB, disabledC}

	apps = []Application{
		{ID: "app-a1", TenantID: "tenant-a", Name: "Acme Payroll", Description: "payroll suite"},
		{ID: "app-a2", TenantID: "tenant-a", Name: "Acme Directory", Description: "employee directory"},
		{ID: "app-b1", TenantID: "tenant-b", Name: "Globex Payroll", Description: "payroll suite"},
	}

	users = []User{
		{ID: "user-a1", TenantID: "tenant-a", ApplicationID: "app-a1", Username: "alice", Email: "alice@acme.example"},
		{ID: "user-a2", TenantID: "tenant-a", ApplicationID: "app-a1", Username: "andrew", Email: "andrew@acme.example"},
		{ID: "user-a3", TenantID: "tenant-a", ApplicationID: "app-a2", Username: "anna", Email: "anna@acme.example"},
		{ID: "user-b1", TenantID: "tenant-b", ApplicationID: "app-b1", Username: "bob", Email: "bob@globex.example"},
		{ID: "user-b2", TenantID: "tenant-b", ApplicationID: "app-b1", Username: "bea", Email: "bea@globex.example"},
	}
	return tenants, admins, apps, users, nil
}
