package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"

	"pkgrepo/internal/service"
)

// Server wires the service to the HTTP API.
type Server struct {
	svc *service.Service
}

// NewRouter builds an authenticated mux exposing the repository API.
func NewRouter(svc *service.Service, tokens TokenConfig) http.Handler {
	s := &Server{svc: svc}
	mux := http.NewServeMux()

	mux.HandleFunc("GET /packages", s.listPackages)
	mux.HandleFunc("GET /packages/{name}/{version}", s.getPackage)
	mux.HandleFunc("PUT /packages/{name}/{version}", s.uploadPackage)
	mux.HandleFunc("GET /packages/{name}/{version}/download", s.downloadPackage)
	mux.HandleFunc("GET /packages/{name}/{version}/impact", s.packageImpact)

	mux.HandleFunc("POST /builds", s.registerBuild)
	mux.HandleFunc("POST /builds/{id}/finish", s.finishBuild)

	mux.HandleFunc("POST /delete-requests", s.createDeleteRequest)
	mux.HandleFunc("GET /delete-requests", s.listDeleteRequests)
	mux.HandleFunc("GET /delete-requests/{id}", s.getDeleteRequest)
	mux.HandleFunc("POST /delete-requests/{id}/withdraw", s.withdrawDeleteRequest)
	mux.HandleFunc("POST /delete-requests/{id}/confirm", s.confirmDeleteRequest)

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	return tokens.middleware(mux)
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

type errorBody struct {
	Error string `json:"error"`
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, errorBody{Error: msg})
}

// mapServiceError translates service sentinel errors into HTTP status codes.
func mapServiceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, service.ErrNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, service.ErrAlreadyExists), errors.Is(err, service.ErrPendingExists):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, service.ErrBadRequest):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, service.ErrTooSoon):
		writeError(w, http.StatusPreconditionFailed, err.Error())
	case errors.Is(err, service.ErrDifferentAccount):
		writeError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, service.ErrNotRevocable), errors.Is(err, service.ErrNotConfirmable):
		writeError(w, http.StatusConflict, err.Error())
	default:
		var referenced *service.ErrReferenced
		if errors.As(err, &referenced) {
			writeJSON(w, http.StatusConflict, map[string]any{
				"error":         err.Error(),
				"referenced_by": referenced.Builds,
			})
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
	}
}
