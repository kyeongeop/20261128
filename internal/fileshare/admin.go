package fileshare

import (
	"encoding/json"
	"errors"
	"net/http"
)

type freezeRequest struct {
	Reason string `json:"reason"`
}

type unfreezeRequest struct {
	Reason  string `json:"reason"`
	Confirm bool   `json:"confirm"`
}

func (s *Server) handleFreeze(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", "admin token required")
		return
	}
	var req freezeRequest
	if err := decodeBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", err.Error())
		return
	}
	actorID := r.Header.Get("X-Actor-Id")
	if actorID == "" {
		actorID = "admin"
	}
	if err := s.freeze.Freeze(actorID, req.Reason); err != nil {
		if errors.Is(err, ErrAlreadyFrozen) {
			writeError(w, http.StatusConflict, "already_frozen", err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	s.audit.Record(Event{
		Action:  "freeze",
		ActorID: actorID,
		Actor:   ActorUser,
		Reason:  req.Reason,
		Granted: true,
	})
	writeJSON(w, http.StatusOK, s.freeze.Status())
}

func (s *Server) handleUnfreeze(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", "admin token required")
		return
	}
	var req unfreezeRequest
	if err := decodeBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", err.Error())
		return
	}
	actorID := r.Header.Get("X-Actor-Id")
	if actorID == "" {
		actorID = "admin"
	}
	err := s.freeze.Unfreeze(actorID, req.Reason, req.Confirm)
	if err != nil {
		status, code := statusForError(err)
		writeError(w, status, code, err.Error())
		return
	}
	s.audit.Record(Event{
		Action:  "unfreeze",
		ActorID: actorID,
		Actor:   ActorUser,
		Reason:  req.Reason,
		Granted: true,
	})
	writeJSON(w, http.StatusOK, s.freeze.Status())
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", "admin token required")
		return
	}
	writeJSON(w, http.StatusOK, s.freeze.Status())
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", "admin token required")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": s.audit.Events(auditLimit)})
}

func decodeBody(r *http.Request, target any) error {
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	return decoder.Decode(target)
}
