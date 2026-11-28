package console

import (
	"embed"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log"
	"net/http"
	"strings"
)

//go:embed static/*
var staticContent embed.FS

const maxRequestBody = 1 << 20

type Server struct {
	service       *Service
	defaultUserID string
	handler       http.Handler
}

func NewServer(service *Service, defaultUserID string) http.Handler {
	server := &Server{
		service:       service,
		defaultUserID: defaultUserID,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", server.health)
	mux.HandleFunc("GET /api/me", server.me)
	mux.HandleFunc("GET /api/devices", server.listDevices)
	mux.HandleFunc("POST /api/devices", server.registerDevice)
	mux.HandleFunc("GET /api/devices/{deviceID}", server.getDevice)
	mux.HandleFunc("POST /api/devices/{deviceID}/verify", server.verifyDevice)
	mux.HandleFunc("POST /api/devices/{deviceID}/revoke", server.revokeDevice)
	mux.HandleFunc("DELETE /api/devices/{deviceID}", server.revokeDevice)

	static, err := fs.Sub(staticContent, "static")
	if err != nil {
		panic("load embedded console: " + err.Error())
	}
	mux.Handle("GET /", http.FileServerFS(static))
	server.handler = securityHeaders(mux)
	return server.handler
}

func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	userID, ok := s.requestUser(w, r)
	if !ok {
		return
	}
	user, found := s.service.User(userID)
	if !found {
		writeAPIError(w, ErrUserNotFound)
		return
	}
	writeJSON(w, http.StatusOK, user)
}

func (s *Server) listDevices(w http.ResponseWriter, r *http.Request) {
	userID, ok := s.requestUser(w, r)
	if !ok {
		return
	}
	devices, err := s.service.ListDevices(userID)
	if err != nil {
		writeAPIError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, devices)
}

func (s *Server) getDevice(w http.ResponseWriter, r *http.Request) {
	userID, ok := s.requestUser(w, r)
	if !ok {
		return
	}
	devices, err := s.service.ListDevices(userID)
	if err != nil {
		writeAPIError(w, err)
		return
	}
	deviceID := r.PathValue("deviceID")
	for _, device := range devices {
		if device.ID == deviceID {
			writeJSON(w, http.StatusOK, device)
			return
		}
	}
	writeAPIError(w, ErrDeviceNotFound)
}

func (s *Server) registerDevice(w http.ResponseWriter, r *http.Request) {
	userID, ok := s.requestUser(w, r)
	if !ok {
		return
	}
	var input RegisterDeviceInput
	if err := decodeJSON(w, r, &input, true); err != nil {
		writeJSON(w, http.StatusBadRequest, apiError{Error: err.Error(), Code: "invalid_json"})
		return
	}
	device, err := s.service.RegisterDevice(userID, input)
	if err != nil {
		writeAPIError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, device)
}

func (s *Server) verifyDevice(w http.ResponseWriter, r *http.Request) {
	userID, ok := s.requestUser(w, r)
	if !ok {
		return
	}
	var input VerifyDeviceInput
	if err := decodeJSON(w, r, &input, false); err != nil {
		writeJSON(w, http.StatusBadRequest, apiError{Error: err.Error(), Code: "invalid_json"})
		return
	}
	device, err := s.service.VerifyDevice(userID, r.PathValue("deviceID"), input)
	if err != nil {
		writeAPIError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, device)
}

func (s *Server) revokeDevice(w http.ResponseWriter, r *http.Request) {
	userID, ok := s.requestUser(w, r)
	if !ok {
		return
	}
	var body struct {
		Reason string `json:"reason"`
	}
	if err := decodeJSON(w, r, &body, false); err != nil {
		writeJSON(w, http.StatusBadRequest, apiError{Error: err.Error(), Code: "invalid_json"})
		return
	}
	if body.Reason == "" {
		body.Reason = strings.TrimSpace(r.URL.Query().Get("reason"))
	}
	result, err := s.service.RevokeDevice(userID, r.PathValue("deviceID"), body.Reason)
	if err != nil {
		writeAPIError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) requestUser(w http.ResponseWriter, r *http.Request) (string, bool) {
	userID := strings.TrimSpace(r.Header.Get("X-User-ID"))
	if userID == "" {
		userID = s.defaultUserID
	}
	if userID == "" {
		writeAPIError(w, ErrUserNotFound)
		return "", false
	}
	if _, found := s.service.User(userID); !found {
		writeAPIError(w, ErrUserNotFound)
		return "", false
	}
	return userID, true
}

type apiError struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

func writeAPIError(w http.ResponseWriter, err error) {
	status := http.StatusInternalServerError
	code := "internal_error"
	message := "internal server error"
	switch {
	case errors.Is(err, ErrValidation):
		status, code, message = http.StatusBadRequest, "invalid_input", err.Error()
	case errors.Is(err, ErrUserNotFound):
		status, code, message = http.StatusUnauthorized, "unauthenticated", "unknown user"
	case errors.Is(err, ErrDeviceNotFound):
		status, code, message = http.StatusNotFound, "device_not_found", "device not found"
	case errors.Is(err, ErrForbidden):
		status, code, message = http.StatusForbidden, "forbidden", "device does not belong to this user"
	case errors.Is(err, ErrDeviceRevoked):
		status, code, message = http.StatusConflict, "device_revoked", "device is already revoked"
	default:
		log.Printf("device trust API error: %v", err)
	}
	writeJSON(w, status, apiError{Error: message, Code: code})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(value); err != nil {
		log.Printf("write JSON response: %v", err)
	}
}

func decodeJSON(w http.ResponseWriter, r *http.Request, destination any, required bool) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBody)
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(destination); err != nil {
		if errors.Is(err, io.EOF) && !required {
			return nil
		}
		return errors.New("request body must be a JSON object")
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("request body must contain one JSON object")
	}
	return nil
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("X-Frame-Options", "DENY")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		if r.URL.Path == "/" || strings.HasSuffix(r.URL.Path, ".html") {
			w.Header().Set(
				"Content-Security-Policy",
				"default-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'",
			)
		}
		next.ServeHTTP(w, r)
	})
}
