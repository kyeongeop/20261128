package mfareset

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

// Handler 暴露 MFA 重置工作流的 JSON API。
type Handler struct {
	svc *Service
	mux *http.ServeMux
}

func NewHandler(svc *Service) *Handler {
	h := &Handler{svc: svc, mux: http.NewServeMux()}
	h.mux.HandleFunc("POST /mfa-reset-requests", h.create)
	h.mux.HandleFunc("GET /mfa-reset-requests", h.list)
	h.mux.HandleFunc("GET /mfa-reset-requests/{id}", h.get)
	h.mux.HandleFunc("POST /mfa-reset-requests/{id}/approve", h.approve)
	h.mux.HandleFunc("POST /mfa-reset-requests/{id}/reject", h.reject)
	h.mux.HandleFunc("POST /mfa-reset-requests/{id}/revoke", h.revoke)
	h.mux.HandleFunc("POST /mfa-reset-requests/{id}/reregister", h.reregister)
	h.mux.HandleFunc("POST /access-check", h.accessCheck)
	return h
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mux.ServeHTTP(w, r)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, err error) {
	code := http.StatusInternalServerError
	switch {
	case errors.Is(err, ErrNotFound):
		code = http.StatusNotFound
	case errors.Is(err, ErrInvalidInput):
		code = http.StatusBadRequest
	case errors.Is(err, ErrInvalidState), errors.Is(err, ErrWindowNotAllowed):
		code = http.StatusConflict
	case errors.Is(err, ErrHighSensitivity):
		code = http.StatusForbidden
	}
	writeJSON(w, code, map[string]string{"error": err.Error()})
}

type createRequest struct {
	UserID        string         `json:"user_id"`
	Reason        string         `json:"reason"`
	NotifyChannel NotifyChannel  `json:"notify_channel"`
	EndConditions []EndCondition `json:"end_conditions"`
}

func (h *Handler) create(w http.ResponseWriter, r *http.Request) {
	var in createRequest
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, errors.Join(ErrInvalidInput, err))
		return
	}
	req, err := h.svc.Submit(in.UserID, in.Reason, in.NotifyChannel, in.EndConditions)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, req)
}

func (h *Handler) list(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, h.svc.List())
}

func (h *Handler) get(w http.ResponseWriter, r *http.Request) {
	req, err := h.svc.Get(r.PathValue("id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, req)
}

type approveRequest struct {
	ApproverID    string `json:"approver_id"`
	WindowMinutes int    `json:"window_minutes"`
}

func (h *Handler) approve(w http.ResponseWriter, r *http.Request) {
	var in approveRequest
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, errors.Join(ErrInvalidInput, err))
		return
	}
	req, err := h.svc.Approve(r.PathValue("id"), in.ApproverID, time.Duration(in.WindowMinutes)*time.Minute)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, req)
}

type rejectRequest struct {
	ApproverID string `json:"approver_id"`
	Reason     string `json:"reason"`
}

func (h *Handler) reject(w http.ResponseWriter, r *http.Request) {
	var in rejectRequest
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, errors.Join(ErrInvalidInput, err))
		return
	}
	req, err := h.svc.Reject(r.PathValue("id"), in.ApproverID, in.Reason)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, req)
}

type revokeRequest struct {
	ApproverID string `json:"approver_id"`
}

func (h *Handler) revoke(w http.ResponseWriter, r *http.Request) {
	var in revokeRequest
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, errors.Join(ErrInvalidInput, err))
		return
	}
	req, err := h.svc.Revoke(r.PathValue("id"), in.ApproverID)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, req)
}

func (h *Handler) reregister(w http.ResponseWriter, r *http.Request) {
	req, err := h.svc.Reregister(r.PathValue("id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, req)
}

type accessCheckRequest struct {
	UserID      string      `json:"user_id"`
	Sensitivity Sensitivity `json:"sensitivity"`
}

func (h *Handler) accessCheck(w http.ResponseWriter, r *http.Request) {
	var in accessCheckRequest
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, errors.Join(ErrInvalidInput, err))
		return
	}
	if strings.TrimSpace(in.UserID) == "" {
		writeErr(w, errors.Join(ErrInvalidInput, errors.New("user_id is required")))
		return
	}
	if err := h.svc.CheckAccess(in.UserID, in.Sensitivity); err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"result": "allowed"})
}
