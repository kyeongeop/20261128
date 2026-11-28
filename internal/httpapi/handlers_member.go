package httpapi

import (
	"errors"
	"net/http"

	"teamfileshare/internal/guest"
)

type invitationDTO struct {
	ID            string      `json:"id"`
	Code          string      `json:"code"`
	DisplayName   string      `json:"display_name"`
	HasPassphrase bool        `json:"has_passphrase"`
	Directories   []guest.Dir `json:"directories"`
	ExpiresAt     string      `json:"expires_at"`
	InvitedBy     string      `json:"invited_by"`
	CreatedAt     string      `json:"created_at"`
	Status        string      `json:"status"`
	RevokedAt     string      `json:"revoked_at,omitempty"`
}

func toDTO(service *guest.Service, inv *guest.Invitation) invitationDTO {
	return invitationDTO{
		ID:            inv.ID,
		Code:          inv.Code,
		DisplayName:   inv.DisplayName,
		HasPassphrase: inv.PassphraseHash != "",
		Directories:   inv.Directories,
		ExpiresAt:     inv.ExpiresAt,
		InvitedBy:     inv.InvitedBy,
		CreatedAt:     inv.CreatedAt,
		Status:        service.Status(inv),
		RevokedAt:     inv.RevokedAt,
	}
}

func (s *Server) handleCreate(w http.ResponseWriter, r *http.Request) {
	var req guest.CreateInvitationRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	member := memberFrom(r.Context())
	invitation, err := s.service.CreateInvitation(req, member.ID)
	if err != nil {
		writeGuestError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, toDTO(s.service, invitation))
}

func (s *Server) handleList(w http.ResponseWriter, r *http.Request) {
	invitations := s.service.ListInvitations()
	out := make([]invitationDTO, 0, len(invitations))
	for _, invitation := range invitations {
		out = append(out, toDTO(s.service, invitation))
	}
	writeJSON(w, http.StatusOK, map[string]any{"invitations": out})
}

func (s *Server) handleRevoke(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	invitation, err := s.service.Revoke(id)
	if err != nil {
		if errors.Is(err, guest.ErrNotFound) {
			writeError(w, http.StatusNotFound, "invitation not found")
			return
		}
		writeGuestError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, toDTO(s.service, invitation))
}
