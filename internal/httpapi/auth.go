// Package httpapi exposes the repository service over HTTP using only
// the Go standard library (net/http).
package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
)

// Role constants for the simple role-based access model.
const (
	RoleMaintainer = "maintainer"
	RoleAdmin      = "admin"
)

// Principal is the authenticated caller.
type Principal struct {
	User string `json:"user"`
	Role string `json:"role"`
}

type principalKey struct{}

// TokenConfig maps bearer tokens to principals.
type TokenConfig map[string]Principal

// LoadTokens reads a JSON file mapping token -> {"user":..., "role":...}.
func LoadTokens(path string) (TokenConfig, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var tc TokenConfig
	if err := json.Unmarshal(b, &tc); err != nil {
		return nil, err
	}
	for _, p := range tc {
		if p.User == "" || (p.Role != RoleMaintainer && p.Role != RoleAdmin) {
			return nil, errors.New("tokens.json entries need user and role (maintainer|admin)")
		}
	}
	return tc, nil
}

func (tc TokenConfig) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := tc[bearerToken(r)]
		if !ok {
			writeError(w, http.StatusUnauthorized, "invalid or missing bearer token")
			return
		}
		ctx := context.WithValue(r.Context(), principalKey{}, p)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func bearerToken(r *http.Request) string {
	const prefix = "Bearer "
	h := r.Header.Get("Authorization")
	if len(h) > len(prefix) && h[:len(prefix)] == prefix {
		return h[len(prefix):]
	}
	return ""
}

func principalFrom(ctx context.Context) Principal {
	p, _ := ctx.Value(principalKey{}).(Principal)
	return p
}

func requireRole(p Principal, roles ...string) bool {
	for _, role := range roles {
		if p.Role == role {
			return true
		}
	}
	return false
}
