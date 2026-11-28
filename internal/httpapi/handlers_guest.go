package httpapi

import (
	"errors"
	"net/http"

	"teamfileshare/internal/guest"
)

type joinRequest struct {
	Code       string `json:"code"`
	Passphrase string `json:"passphrase,omitempty"`
}

type joinResponse struct {
	Token       string      `json:"token"`
	DisplayName string      `json:"display_name"`
	Directories []guest.Dir `json:"directories"`
}

func (s *Server) handleJoin(w http.ResponseWriter, r *http.Request) {
	var req joinRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	session, invitation, err := s.service.Join(req.Code, req.Passphrase)
	if err != nil {
		writeGuestError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, joinResponse{
		Token:       session.Token,
		DisplayName: session.DisplayName,
		Directories: s.service.GuestDirectories(invitation),
	})
}

func (s *Server) handleGuestDirectories(w http.ResponseWriter, r *http.Request, session *guest.Session, invitation *guest.Invitation) {
	writeJSON(w, http.StatusOK, map[string]any{
		"display_name": session.DisplayName,
		"directories":  s.service.GuestDirectories(invitation),
	})
}

func (s *Server) handleBrowse(w http.ResponseWriter, r *http.Request, session *guest.Session, invitation *guest.Invitation) {
	relative := r.URL.Query().Get("path")
	if relative == "" {
		writeError(w, http.StatusBadRequest, "query parameter path is required")
		return
	}
	cleaned, entries, err := s.service.ListDir(invitation, relative)
	if err != nil {
		writeGuestError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"path":    cleaned,
		"entries": entries,
	})
}

func (s *Server) handleFile(w http.ResponseWriter, r *http.Request, session *guest.Session, invitation *guest.Invitation) {
	relative := r.URL.Query().Get("path")
	if relative == "" {
		writeError(w, http.StatusBadRequest, "query parameter path is required")
		return
	}
	name, file, info, err := s.service.ReadFile(invitation, relative)
	if err != nil {
		if errors.Is(err, guest.ErrInvalidInput) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeGuestError(w, err)
		return
	}
	defer file.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment; filename=\""+name+"\"")
	http.ServeContent(w, r, name, info.ModTime(), file)
}
