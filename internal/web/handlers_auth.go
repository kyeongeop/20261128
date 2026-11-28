package web

import (
	"errors"
	"net/http"

	"recovery-console/internal/service"
)

func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.currentSession(r); ok {
		http.Redirect(w, r, "/console", http.StatusSeeOther)
		return
	}
	s.tmpl.render(w, http.StatusOK, "login", map[string]any{
		"Error": r.URL.Query().Get("error"),
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	user, err := s.svc.Authenticate(r.FormValue("username"), r.FormValue("password"))
	if err != nil {
		http.Redirect(w, r, "/login?error=invalid+credentials", http.StatusSeeOther)
		return
	}
	sess, err := s.sessions.Create(user.Username, user.Admin)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.issueSession(w, sess)
	if user.Admin {
		http.Redirect(w, r, "/admin", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/console", http.StatusSeeOther)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	s.clearSession(w, r)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) handleRedeemPage(w http.ResponseWriter, r *http.Request) {
	s.tmpl.render(w, http.StatusOK, "redeem", map[string]any{
		"Error":  r.URL.Query().Get("error"),
		"Status": r.URL.Query().Get("status"),
	})
}

func (s *Server) handleRedeemForm(w http.ResponseWriter, r *http.Request) {
	username := r.FormValue("username")
	code := r.FormValue("code")
	view, err := s.svc.Redeem(username, code)
	if err != nil {
		http.Redirect(w, r, "/redeem?error="+http.StatusText(http.StatusUnauthorized), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/redeem?status=ok&remaining="+itoa(view.Remaining), http.StatusSeeOther)
}

// ---- JSON API -------------------------------------------------------------

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (s *Server) handleAPILogin(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	user, err := s.svc.Authenticate(req.Username, req.Password)
	if err != nil {
		writeJSONError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	sess, err := s.sessions.Create(user.Username, user.Admin)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.issueSession(w, sess)
	writeJSON(w, http.StatusOK, map[string]any{
		"username":   user.Username,
		"admin":      user.Admin,
		"expires_at": sess.ExpiresAt,
	})
}

func (s *Server) handleAPILogout(w http.ResponseWriter, r *http.Request) {
	s.clearSession(w, r)
	writeJSON(w, http.StatusOK, map[string]string{"status": "logged out"})
}

type redeemRequest struct {
	Username string `json:"username"`
	Code     string `json:"code"`
}

// handleAPIRedeem is intentionally unauthenticated: a recovery code is the
// credential used to regain access to a locked-out account.
func (s *Server) handleAPIRedeem(w http.ResponseWriter, r *http.Request) {
	var req redeemRequest
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	view, err := s.svc.Redeem(req.Username, req.Code)
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, map[string]any{
			"status":    "redeemed",
			"batch":     view,
			"remaining": view.Remaining,
		})
	case errors.Is(err, service.ErrNoActiveBatch):
		writeJSONError(w, http.StatusConflict, err.Error())
	default:
		writeJSONError(w, http.StatusUnauthorized, "recovery code invalid or already used")
	}
}
