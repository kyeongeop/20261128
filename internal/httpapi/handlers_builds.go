package httpapi

import (
	"encoding/json"
	"net/http"

	"pkgrepo/internal/store"
)

type registerBuildRequest struct {
	Uses []store.PackageRef `json:"uses"`
}

type finishBuildRequest struct {
	State string `json:"state"`
}

func (s *Server) registerBuild(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	var req registerBuildRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	build, err := s.svc.RegisterBuild(p.User, req.Uses)
	if err != nil {
		mapServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, build)
}

func (s *Server) finishBuild(w http.ResponseWriter, r *http.Request) {
	var req finishBuildRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	build, err := s.svc.FinishBuild(r.PathValue("id"), req.State)
	if err != nil {
		mapServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, build)
}
