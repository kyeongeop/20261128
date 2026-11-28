package web

import (
	"errors"
	"net/http"

	"recovery-console/internal/service"
	"recovery-console/internal/store"
)

// handleAdminPage renders the directory with batch metadata and a
// "regenerate" action per user. No plaintext recovery code is ever available
// on this page or through the backing API.
func (s *Server) handleAdminPage(w http.ResponseWriter, r *http.Request) {
	sess, _ := sessionFrom(r.Context())
	users, err := s.svc.ListUsers()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.tmpl.render(w, http.StatusOK, "admin", map[string]any{
		"Session": sess,
		"Users":   users,
		"Notice":  r.URL.Query().Get("notice"),
	})
}

// handleAdminRotateForm regenerates codes for another user. The rotation
// result's plaintext codes are deliberately discarded: the user must obtain
// them from their own download page after the next sign-in.
func (s *Server) handleAdminRotateForm(w http.ResponseWriter, r *http.Request) {
	target := r.PathValue("username")
	if _, err := s.svc.RotateAsAdmin(target); err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, store.ErrNotFound) {
			code = http.StatusNotFound
		}
		http.Error(w, err.Error(), code)
		return
	}
	http.Redirect(w, r, "/admin?notice=rotation+completed+for+"+target, http.StatusSeeOther)
}

func (s *Server) handleAPIListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.svc.ListUsers()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

// handleAPIAdminRotate returns metadata only. The response schema contains
// no "codes" field, making the no-plaintext guarantee explicit for API clients.
func (s *Server) handleAPIAdminRotate(w http.ResponseWriter, r *http.Request) {
	target := r.PathValue("username")
	view, err := s.svc.RotateAsAdmin(target)
	switch {
	case err == nil:
		writeJSON(w, http.StatusCreated, map[string]any{
			"batch":   view,
			"message": "previous codes revoked; the user owns the plaintext download",
		})
	case errors.Is(err, store.ErrNotFound):
		writeJSONError(w, http.StatusNotFound, "user not found")
	case errors.Is(err, service.ErrAdminAccessDenied):
		writeJSONError(w, http.StatusForbidden, err.Error())
	default:
		writeJSONError(w, http.StatusInternalServerError, err.Error())
	}
}
