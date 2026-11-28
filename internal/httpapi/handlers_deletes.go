package httpapi

import (
	"encoding/json"
	"net/http"
)

type createDeleteRequest struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

func (s *Server) createDeleteRequest(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	if !requireRole(p, RoleMaintainer, RoleAdmin) {
		writeError(w, http.StatusForbidden, "maintainer or admin role required")
		return
	}
	var req createDeleteRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	del, impact, err := s.svc.RequestDeletion(req.Name, req.Version, p.User)
	if err != nil {
		mapServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"delete_request": del,
		"impact":         impact,
	})
}

func (s *Server) listDeleteRequests(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"delete_requests": s.svc.ListRequests(),
	})
}

func (s *Server) getDeleteRequest(w http.ResponseWriter, r *http.Request) {
	del, impact, err := s.svc.GetRequest(r.PathValue("id"))
	if err != nil {
		mapServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"delete_request": del,
		"impact":         impact,
	})
}

func (s *Server) withdrawDeleteRequest(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	del, err := s.svc.Withdraw(r.PathValue("id"), p.User, p.Role == RoleAdmin)
	if err != nil {
		mapServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, del)
}

func (s *Server) confirmDeleteRequest(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	// The final confirmation needs a second, separately privileged account.
	if p.Role != RoleAdmin {
		writeError(w, http.StatusForbidden, "admin role required to confirm deletion")
		return
	}
	del, impact, err := s.svc.Confirm(r.PathValue("id"), p.User)
	if err != nil {
		mapServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"delete_request": del,
		"impact":         impact,
	})
}
