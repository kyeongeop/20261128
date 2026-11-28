package repository

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

// Server exposes a Repository over HTTP. Administrative operations require an
// admin bearer token; package downloads require only a download credential.
type Server struct {
	repo       *Repository
	adminToken string
	handler    http.Handler
}

// NewServer creates an HTTP server. The admin token is compared exactly and is
// required to issue or revoke credentials. An empty token disables all
// administrative endpoints with HTTP 503.
func NewServer(repo *Repository, adminToken string) *Server {
	s := &Server{repo: repo, adminToken: adminToken}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/packages/{name}/{version}/credentials", s.handleIssueCredential)
	mux.HandleFunc("GET /api/v1/packages/{name}/{version}/download", s.handleBoundDownload)
	mux.HandleFunc("GET /api/v1/download/{token}", s.handleTokenDownload)
	mux.HandleFunc("GET /api/v1/download", s.handleTokenDownload)
	mux.HandleFunc("GET /download/{token}", s.handleTokenDownload)
	mux.HandleFunc("GET /download", s.handleTokenDownload)
	mux.HandleFunc("GET /api/v1/credentials/{id}", s.handleGetCredential)
	mux.HandleFunc("DELETE /api/v1/credentials/{id}", s.handleRevokeCredential)
	mux.HandleFunc("GET /healthz", s.handleHealth)
	s.handler = commonHeaders(mux)
	return s
}

// Handler returns the server's HTTP handler.
func (s *Server) Handler() http.Handler {
	return s.handler
}

func commonHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) authorizedAdmin(r *http.Request) (int, string) {
	if s.adminToken == "" {
		return http.StatusServiceUnavailable, "admin API is not configured"
	}
	provided := ""
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		provided = strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
	}
	if provided == "" {
		provided = r.Header.Get("X-Admin-Token")
	}
	if provided == "" || subtle.ConstantTimeCompare([]byte(provided), []byte(s.adminToken)) != 1 {
		return http.StatusUnauthorized, "invalid admin token"
	}
	return 0, ""
}

type errorBody struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, errorBody{Error: message, Code: code})
}

func (s *Server) writeRepositoryError(w http.ResponseWriter, err error) {
	status, code, message := http.StatusInternalServerError, "internal_error", "internal server error"
	switch {
	case errors.Is(err, ErrInvalidInput):
		status, code, message = http.StatusBadRequest, "invalid_request", err.Error()
	case errors.Is(err, ErrPackageNotFound):
		status, code, message = http.StatusNotFound, "package_not_found", "package version not found"
	case errors.Is(err, ErrCredentialNotFound):
		status, code, message = http.StatusNotFound, "credential_not_found", "download credential not found"
	case errors.Is(err, ErrInvalidCredential):
		status, code, message = http.StatusUnauthorized, "invalid_credential", "invalid download credential"
	case errors.Is(err, ErrCredentialExpired):
		status, code, message = http.StatusGone, "credential_expired", "download credential expired"
	case errors.Is(err, ErrCredentialRevoked):
		status, code, message = http.StatusGone, "credential_revoked", "download credential revoked"
	case errors.Is(err, ErrCredentialExhausted):
		status, code, message = http.StatusGone, "credential_exhausted", "download credential has no remaining uses"
	case errors.Is(err, ErrPurposeMismatch):
		status, code, message = http.StatusForbidden, "purpose_mismatch", "download credential purpose mismatch"
	case errors.Is(err, ErrPackageMismatch):
		status, code, message = http.StatusForbidden, "package_mismatch", "download credential is for another package version"
	}
	writeError(w, status, code, message)
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func invalidPathValue(value string) bool {
	return value == "" || strings.ContainsAny(value, "\x00\r\n")
}
