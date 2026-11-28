package console

import (
	"encoding/json"
	"net/http"
)

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type authResponse struct {
	Token   string  `json:"token"`
	Session Session `json:"session"`
}

type switchTenantRequest struct {
	TenantID string `json:"tenant_id"`
}

func decodeBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "request body must be valid JSON with the expected fields")
		return false
	}
	return true
}

func sessionOf(admin Admin) Session {
	return Session{
		AdminID:  admin.ID,
		Username: admin.Username,
		Role:     admin.Role,
		TenantID: admin.TenantID,
	}
}

// handleLogin verifies credentials against the store and issues a signed token.
// It deliberately answers with the same generic error for unknown user and
// bad password so the endpoint does not enumerate administrator accounts.
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if !decodeBody(w, r, &req) {
		return
	}
	if req.Username == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "invalid_body", "username and password are required")
		return
	}

	admin, ok := s.store.AdminByUsername(req.Username)
	if !ok || !admin.Enabled {
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "username or password is incorrect")
		return
	}
	valid, err := VerifyPassword(req.Password, admin.Salt, admin.PasswordHash)
	if err != nil || !valid {
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "username or password is incorrect")
		return
	}

	// A tenant admin's initial context is the live binding in the store, not
	// any value supplied by the login request.
	if admin.Role == RoleTenantAdmin {
		if _, err := s.store.ResolveScope(admin.Role, admin.TenantID, admin.TenantID); err != nil {
			writeError(w, http.StatusForbidden, "tenant_unavailable", "bound tenant is not available: "+err.Error())
			return
		}
	}
	token, err := s.issuer.Issue(admin)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "token_error", "failed to issue token")
		return
	}
	writeJSON(w, http.StatusOK, authResponse{Token: token, Session: sessionOf(admin)})
}

// handleSwitchTenant re-validates the requested context server-side and issues
// a freshly signed token. Page state from the client is never trusted.
func (s *Server) handleSwitchTenant(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r)

	var req switchTenantRequest
	if !decodeBody(w, r, &req) {
		return
	}

	effective := req.TenantID
	if p.Admin.Role == RoleTenantAdmin {
		// Tenant admins can only re-confirm their own tenant. Asking for any
		// other tenant, including an empty value, is rejected.
		if effective == "" {
			writeError(w, http.StatusBadRequest, "tenant_required", "tenant administrators cannot enter the global scope")
			return
		}
		if effective != p.Admin.TenantID {
			writeError(w, http.StatusForbidden, "tenant_forbidden", "tenant administrators cannot switch to another tenant")
			return
		}
	}

	if _, err := s.store.ResolveScope(p.Admin.Role, p.Admin.TenantID, effective); err != nil {
		switch err {
		case ErrScopeDenied:
			writeError(w, http.StatusForbidden, "tenant_forbidden", "tenant administrators cannot access another tenant")
		case ErrTenantNotFound:
			writeError(w, http.StatusNotFound, "tenant_not_found", "requested tenant does not exist")
		case ErrTenantInactive:
			writeError(w, http.StatusConflict, "tenant_inactive", "requested tenant is disabled")
		default:
			writeError(w, http.StatusInternalServerError, "scope_error", err.Error())
		}
		return
	}

	updated := p.Admin
	updated.TenantID = effective
	token, err := s.issuer.Issue(updated)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "token_error", "failed to issue token")
		return
	}
	writeJSON(w, http.StatusOK, authResponse{Token: token, Session: sessionOf(updated)})
}

// handleSession returns the context the server actually derived from the
// verified token and live store lookup.
func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r)
	writeJSON(w, http.StatusOK, Session{
		AdminID:  p.Admin.ID,
		Username: p.Admin.Username,
		Role:     p.Admin.Role,
		TenantID: p.TokenTenant,
	})
}

// handleOverview returns aggregate counts filtered to the resolved scope.
func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r)
	tenantID, ok := s.resolveScope(w, r, p)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, s.store.Overview(tenantID))
}

// handleApplications lists applications and per-application user counts, both
// constrained to the resolved tenant scope.
func (s *Server) handleApplications(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r)
	tenantID, ok := s.resolveScope(w, r, p)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"applications": s.store.ListApplications(tenantID)})
}

// handleUsers lists users constrained to the resolved tenant scope.
func (s *Server) handleUsers(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r)
	tenantID, ok := s.resolveScope(w, r, p)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": s.store.ListUsers(tenantID)})
}

// handleExport emits a downloadable JSON export containing only records inside
// the resolved tenant scope. Tenant admins can never export another tenant.
func (s *Server) handleExport(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r)
	tenantID, ok := s.resolveScope(w, r, p)
	if !ok {
		return
	}
	envelope := s.store.Export(tenantID)
	w.Header().Set("Content-Disposition", `attachment; filename="tenant-export.json"`)
	writeJSON(w, http.StatusOK, envelope)
}
