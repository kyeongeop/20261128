package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"

	"teamfileshare/internal/guest"
)

// Server 持有访客邀请 HTTP 接口的依赖。
type Server struct {
	service *guest.Service
	members map[string]Member
}

// NewServer 组装路由处理器。
func NewServer(service *guest.Service, members map[string]Member) *Server {
	return &Server{service: service, members: members}
}

// Handler 注册全部路由。
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/invitations", s.requireMember(s.handleCreate))
	mux.HandleFunc("GET /api/invitations", s.requireMember(s.handleList))
	mux.HandleFunc("POST /api/invitations/{id}/revoke", s.requireMember(s.handleRevoke))
	mux.HandleFunc("POST /api/guest/join", s.handleJoin)
	mux.HandleFunc("GET /api/guest/directories", s.requireGuest(s.handleGuestDirectories))
	mux.HandleFunc("GET /api/guest/browse", s.requireGuest(s.handleBrowse))
	mux.HandleFunc("GET /api/guest/files", s.requireGuest(s.handleFile))
	return mux
}

func (s *Server) requireMember(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := bearerToken(r)
		member, ok := s.members[token]
		if !ok {
			writeError(w, http.StatusUnauthorized, "member credentials required")
			return
		}
		r = r.WithContext(withMember(r.Context(), member))
		next(w, r)
	}
}

func (s *Server) requireGuest(next func(http.ResponseWriter, *http.Request, *guest.Session, *guest.Invitation)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := bearerToken(r)
		session, invitation, err := s.service.Authenticate(token)
		if err != nil {
			writeGuestError(w, err)
			return
		}
		next(w, r, session, invitation)
	}
}

func bearerToken(r *http.Request) string {
	token := r.Header.Get("Authorization")
	if len(token) > 7 && token[:7] == "Bearer " {
		return token[7:]
	}
	return ""
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

type errorBody struct {
	Error string `json:"error"`
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, errorBody{Error: message})
}

func writeGuestError(w http.ResponseWriter, err error) {
	status := http.StatusInternalServerError
	switch {
	case errors.Is(err, guest.ErrNotFound):
		status = http.StatusUnauthorized
	case errors.Is(err, guest.ErrRevoked), errors.Is(err, guest.ErrExpired):
		status = http.StatusForbidden
	case errors.Is(err, guest.ErrBadPassphrase):
		status = http.StatusUnauthorized
	case errors.Is(err, guest.ErrDirectoryNotAllowed):
		status = http.StatusForbidden
	case errors.Is(err, guest.ErrDirectoryMissing):
		status = http.StatusGone
	case errors.Is(err, guest.ErrInvalidInput):
		status = http.StatusBadRequest
	}
	writeError(w, status, err.Error())
}

func decodeJSON(r *http.Request, target any) error {
	decoder := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	return nil
}
