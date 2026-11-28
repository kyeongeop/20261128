package console

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
)

type contextKey string

const principalKey contextKey = "eimconsole.principal"

// Principal is the authenticated identity established for a single request.
// It is derived from a verified token plus a live lookup in the store; it is
// never taken from request body or page state.
type Principal struct {
	Admin       Admin
	TenantID    string
	TokenTenant string
}

// Server wires the store, token issuer and HTTP routes together.
type Server struct {
	store  *Store
	issuer *TokenIssuer
	mux    *http.ServeMux
}

// NewServer builds the routed HTTP handler.
func NewServer(store *Store, issuer *TokenIssuer) *Server {
	s := &Server{store: store, issuer: issuer, mux: http.NewServeMux()}

	s.mux.HandleFunc("POST /api/auth/login", s.handleLogin)
	s.mux.HandleFunc("POST /api/auth/switch-tenant", s.authenticate(s.handleSwitchTenant))
	s.mux.HandleFunc("GET /api/session", s.authenticate(s.handleSession))
	s.mux.HandleFunc("GET /api/overview", s.authenticate(s.handleOverview))
	s.mux.HandleFunc("GET /api/applications", s.authenticate(s.handleApplications))
	s.mux.HandleFunc("GET /api/users", s.authenticate(s.handleUsers))
	s.mux.HandleFunc("GET /api/export", s.authenticate(s.handleExport))

	return s
}

// ServeHTTP makes the server an http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

type apiError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{"error": apiError{Code: code, Message: message}})
}

func bearerToken(r *http.Request) string {
	header := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(header) <= len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return ""
	}
	return strings.TrimSpace(header[len(prefix):])
}

// authenticate verifies the token and, on every request, revalidates the
// tenant context against the live store. A disabled admin, a removed tenant or
// a tenant admin whose token names another tenant all fail here before any
// tenant-owned data is read.
func (s *Server) authenticate(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := bearerToken(r)
		if token == "" {
			writeError(w, http.StatusUnauthorized, "missing_token", "authentication token is required")
			return
		}
		claims, err := s.issuer.Parse(token)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "invalid_token", "token is missing, malformed, expired or tampered")
			return
		}

		admin, ok := s.store.AdminByID(claims.AdminID)
		if !ok || !admin.Enabled {
			writeError(w, http.StatusUnauthorized, "admin_unavailable", "administrator account no longer exists or is disabled")
			return
		}
		if admin.Role != claims.Role || admin.Username != claims.Username {
			writeError(w, http.StatusUnauthorized, "context_mismatch", "token identity no longer matches the administrator record")
			return
		}

		// Revalidate the tenant named by the signed token against live state.
		// Super admins default to the global scope; the token's tenant only
		// proves a previously pinned context still exists, and each request
		// chooses its scope through the explicit query parameter. Tenant
		// admins are pinned to their binding: the token tenant must match it
		// and the tenant must still be active. Nothing here trusts page state.
		principalTenant := ""
		if admin.Role == RoleTenantAdmin {
			if claims.TenantID != admin.TenantID {
				writeError(w, http.StatusUnauthorized, "context_mismatch", "token tenant does not match the administrator binding")
				return
			}
			activeTenant, err := s.store.ResolveScope(RoleTenantAdmin, admin.TenantID, admin.TenantID)
			if err != nil {
				writeError(w, http.StatusUnauthorized, "tenant_context_invalid", "tenant context must be re-established: "+err.Error())
				return
			}
			principalTenant = activeTenant
		} else if claims.TenantID != "" {
			if _, err := s.store.ResolveScope(RoleSuperAdmin, "", claims.TenantID); err != nil {
				writeError(w, http.StatusUnauthorized, "tenant_context_invalid", "tenant context must be re-established: "+err.Error())
				return
			}
		}

		principal := &Principal{Admin: admin, TenantID: principalTenant, TokenTenant: claims.TenantID}
		ctx := context.WithValue(r.Context(), principalKey, principal)
		next(w, r.WithContext(ctx))
	}
}

// resolveScope maps an incoming request to the tenant it may read. The
// tenant_id query parameter is only honored for super admins; a tenant admin
// asking for another tenant is denied outright.
func (s *Server) resolveScope(w http.ResponseWriter, r *http.Request, p *Principal) (string, bool) {
	requested := r.URL.Query().Get("tenant_id")
	if requested == "" && p.Admin.Role == RoleSuperAdmin {
		requested = p.TokenTenant
	}
	tenantID, err := s.store.ResolveScope(p.Admin.Role, p.Admin.TenantID, requested)
	if err == nil {
		return tenantID, true
	}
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
	return "", false
}

// principalFrom extracts the request principal established by authenticate.
func principalFrom(r *http.Request) *Principal {
	p, _ := r.Context().Value(principalKey).(*Principal)
	return p
}
