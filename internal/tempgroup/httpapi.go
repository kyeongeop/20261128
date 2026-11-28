package tempgroup

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"
)

// Handler 暴露临时组成员资格的 JSON API。
type Handler struct {
	svc *Service
	mux *http.ServeMux
}

func NewHandler(svc *Service) *Handler {
	h := &Handler{svc: svc, mux: http.NewServeMux()}

	h.mux.HandleFunc("POST /groups", h.createGroup)
	h.mux.HandleFunc("GET /groups", h.listGroups)
	h.mux.HandleFunc("GET /groups/{id}", h.getGroup)
	h.mux.HandleFunc("POST /groups/{id}/memberships", h.addMembership)
	h.mux.HandleFunc("GET /groups/{id}/memberships", h.listMemberships)

	h.mux.HandleFunc("POST /applications", h.registerApp)

	h.mux.HandleFunc("GET /memberships/{id}", h.getMembership)
	h.mux.HandleFunc("POST /memberships/{id}/revoke", h.revokeMembership)
	h.mux.HandleFunc("POST /memberships/{id}/renewals", h.requestRenewal)
	h.mux.HandleFunc("GET /memberships/{id}/renewals", h.listRenewals)

	h.mux.HandleFunc("POST /renewals/{id}/approve", h.approveRenewal)
	h.mux.HandleFunc("POST /renewals/{id}/reject", h.rejectRenewal)
	h.mux.HandleFunc("GET /renewals/{id}", h.getRenewal)

	h.mux.HandleFunc("GET /users/{userID}/memberships", h.effectiveMemberships)
	h.mux.HandleFunc("POST /maintenance/run", h.runMaintenance)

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
	case errors.Is(err, ErrGroupNotFound), errors.Is(err, ErrMembershipNotFound),
		errors.Is(err, ErrRenewalNotFound), errors.Is(err, ErrAppNotFound):
		code = http.StatusNotFound
	case errors.Is(err, ErrInvalidInput), errors.Is(err, ErrDuplicateMember):
		code = http.StatusBadRequest
	case errors.Is(err, ErrInvalidState):
		code = http.StatusConflict
	}
	writeJSON(w, code, map[string]string{"error": err.Error()})
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		writeErr(w, errors.Join(ErrInvalidInput, err))
		return false
	}
	return true
}

type createGroupRequest struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

func (h *Handler) createGroup(w http.ResponseWriter, r *http.Request) {
	var in createGroupRequest
	if !decode(w, r, &in) {
		return
	}
	g, err := h.svc.CreateGroup(in.Name, in.Description)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, g)
}

func (h *Handler) listGroups(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"groups": h.svc.store.Groups()})
}

func (h *Handler) getGroup(w http.ResponseWriter, r *http.Request) {
	g, err := h.svc.store.GetGroup(r.PathValue("id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, g)
}

type registerAppRequest struct {
	Name       string   `json:"name"`
	WebhookURL string   `json:"webhook_url"`
	DependsOn  []string `json:"depends_on"`
}

func (h *Handler) registerApp(w http.ResponseWriter, r *http.Request) {
	var in registerAppRequest
	if !decode(w, r, &in) {
		return
	}
	a, err := h.svc.RegisterApp(in.Name, in.WebhookURL, in.DependsOn)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, a)
}

type membershipRequest struct {
	UserID    string        `json:"user_id"`
	CreatedBy string        `json:"created_by"`
	Reason    string        `json:"reason"`
	Channel   NotifyChannel `json:"channel"`
	StartAt   time.Time     `json:"start_at"`
	ExpireAt  time.Time     `json:"expire_at"`
}

func (h *Handler) addMembership(w http.ResponseWriter, r *http.Request) {
	var in membershipRequest
	if !decode(w, r, &in) {
		return
	}
	m, err := h.svc.AddMembership(r.PathValue("id"), in.UserID, in.CreatedBy,
		in.Reason, in.Channel, in.StartAt, in.ExpireAt)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, m)
}

func (h *Handler) listMemberships(w http.ResponseWriter, r *http.Request) {
	ms, err := h.svc.ListMemberships(r.PathValue("id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"memberships": ms})
}

func (h *Handler) getMembership(w http.ResponseWriter, r *http.Request) {
	m, err := h.svc.GetMembership(r.PathValue("id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, m)
}

type revokeRequest struct {
	ApproverID string `json:"approver_id"`
}

func (h *Handler) revokeMembership(w http.ResponseWriter, r *http.Request) {
	var in revokeRequest
	if !decode(w, r, &in) {
		return
	}
	m, err := h.svc.Revoke(r.PathValue("id"), in.ApproverID)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, m)
}
