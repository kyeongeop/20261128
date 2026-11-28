package tempgroup

import (
	"net/http"
	"time"
)

type renewalRequestBody struct {
	Reason          string    `json:"reason"`
	RequestedExpiry time.Time `json:"requested_expiry"`
}

func (h *Handler) requestRenewal(w http.ResponseWriter, r *http.Request) {
	var in renewalRequestBody
	if !decode(w, r, &in) {
		return
	}
	rn, err := h.svc.RequestRenewal(r.PathValue("id"), in.Reason, in.RequestedExpiry)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, rn)
}

func (h *Handler) listRenewals(w http.ResponseWriter, r *http.Request) {
	rns, err := h.svc.ListRenewals(r.PathValue("id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"renewals": rns})
}

type approveRenewalRequest struct {
	ApproverID string `json:"approver_id"`
}

func (h *Handler) approveRenewal(w http.ResponseWriter, r *http.Request) {
	var in approveRenewalRequest
	if !decode(w, r, &in) {
		return
	}
	rn, err := h.svc.ApproveRenewal(r.PathValue("id"), in.ApproverID)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rn)
}

type rejectRenewalRequest struct {
	ApproverID string `json:"approver_id"`
	Reason     string `json:"reason"`
}

func (h *Handler) rejectRenewal(w http.ResponseWriter, r *http.Request) {
	var in rejectRenewalRequest
	if !decode(w, r, &in) {
		return
	}
	rn, err := h.svc.RejectRenewal(r.PathValue("id"), in.ApproverID, in.Reason)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rn)
}

func (h *Handler) getRenewal(w http.ResponseWriter, r *http.Request) {
	rn, err := h.svc.GetRenewal(r.PathValue("id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rn)
}

func (h *Handler) effectiveMemberships(w http.ResponseWriter, r *http.Request) {
	ms := h.svc.EffectiveMemberships(r.PathValue("userID"))
	writeJSON(w, http.StatusOK, map[string]any{"memberships": ms})
}

func (h *Handler) runMaintenance(w http.ResponseWriter, r *http.Request) {
	expired, reminded := h.svc.RunMaintenance()
	writeJSON(w, http.StatusOK, map[string]int{
		"expired_memberships": expired,
		"reminders_sent":      reminded,
	})
}
