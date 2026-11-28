// Package web contains the net/http handlers, templates and middleware of
// the recovery-code console. The whole console runs in one process and uses
// only the Go standard library.
package web

import (
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"time"

	"recovery-console/internal/service"
)

const sessionCookie = "rc_session"

// Config holds runtime options for the HTTP server.
type Config struct {
	SessionTTL   time.Duration
	CookieSecure bool
}

// Server bundles the service, sessions and templates behind an http.Handler.
type Server struct {
	svc      *service.Service
	sessions *SessionStore
	cfg      Config
	tmpl     *templates
}

// NewServer constructs the handler with all routes registered.
func NewServer(svc *service.Service, cfg Config) (http.Handler, error) {
	tmpl, err := loadTemplates()
	if err != nil {
		return nil, err
	}
	s := &Server{
		svc:      svc,
		sessions: NewSessionStore(cfg.SessionTTL),
		cfg:      cfg,
		tmpl:     tmpl,
	}

	mux := http.NewServeMux()

	// Public pages and actions.
	mux.HandleFunc("GET /", s.handleRoot)
	mux.HandleFunc("GET /login", s.handleLoginPage)
	mux.HandleFunc("POST /login", s.handleLogin)
	mux.HandleFunc("POST /logout", s.handleLogout)
	mux.HandleFunc("GET /redeem", s.handleRedeemPage)
	mux.HandleFunc("POST /redeem", s.handleRedeemForm)

	// Owner recovery-code pages.
	mux.HandleFunc("GET /console", s.requireUser(s.handleConsole))
	mux.HandleFunc("GET /recovery/download", s.requireUser(s.handleDownloadPage))
	mux.HandleFunc("GET /recovery/download/file", s.requireUser(s.handleDownloadFile))
	mux.HandleFunc("POST /recovery/rotate", s.requireUser(s.handleRotateForm))

	// Administration console.
	mux.HandleFunc("GET /admin", s.requireAdmin(s.handleAdminPage))
	mux.HandleFunc("POST /admin/users/{username}/rotate", s.requireAdmin(s.handleAdminRotateForm))

	// JSON API (same business rules, different content type).
	mux.HandleFunc("POST /api/v1/auth/login", s.handleAPILogin)
	mux.HandleFunc("POST /api/v1/auth/logout", s.handleAPILogout)
	mux.HandleFunc("GET /api/v1/recovery/metadata", s.requireUser(s.handleAPIMetadata))
	mux.HandleFunc("POST /api/v1/recovery/rotate", s.requireUser(s.handleAPIRotate))
	mux.HandleFunc("GET /api/v1/recovery/download", s.requireUser(s.handleAPIDownload))
	mux.HandleFunc("POST /api/v1/recovery/redeem", s.handleAPIRedeem)
	mux.HandleFunc("GET /api/v1/admin/users", s.requireAdmin(s.handleAPIListUsers))
	mux.HandleFunc("POST /api/v1/admin/users/{username}/rotate", s.requireAdmin(s.handleAPIAdminRotate))

	return s.recoverPanic(s.logRequest(mux)), nil
}

func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	http.Redirect(w, r, "/console", http.StatusSeeOther)
}

// ---- shared helpers -------------------------------------------------------

func isAPI(r *http.Request) bool {
	return strings.HasPrefix(r.URL.Path, "/api/")
}

func (s *Server) currentSession(r *http.Request) (Session, bool) {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		return Session{}, false
	}
	return s.sessions.Get(cookie.Value)
}

func (s *Server) issueSession(w http.ResponseWriter, sess Session) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    sess.Token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.cfg.CookieSecure,
		Expires:  sess.ExpiresAt,
	})
}

func (s *Server) clearSession(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(sessionCookie); err == nil {
		s.sessions.Delete(cookie.Value)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.cfg.CookieSecure,
		MaxAge:   -1,
	})
}

func (s *Server) requireUser(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, ok := s.currentSession(r)
		if !ok {
			if isAPI(r) {
				writeJSONError(w, http.StatusUnauthorized, "authentication required")
				return
			}
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		next(w, r.WithContext(withSession(r.Context(), sess)))
	}
}

func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return s.requireUser(func(w http.ResponseWriter, r *http.Request) {
		sess, _ := sessionFrom(r.Context())
		if !sess.Admin {
			if isAPI(r) {
				writeJSONError(w, http.StatusForbidden, "administrator role required")
				return
			}
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("write json: %v", err)
	}
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func (s *Server) logRequest(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		log.Printf("%s %s %s", r.Method, r.URL.Path, time.Since(start))
	})
}

func (s *Server) recoverPanic(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("panic: %v", rec)
				if isAPI(r) {
					writeJSONError(w, http.StatusInternalServerError, "internal error")
					return
				}
				http.Error(w, "internal server error", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}
