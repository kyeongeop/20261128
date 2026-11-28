// Package httpserver exposes the package repository and audit retrieval API.
package httpserver

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"pkgsrv/internal/audit"
	"pkgsrv/internal/idutil"
	"pkgsrv/internal/pkstore"
)

const maxUploadBytes = 100 << 20

// Server wires the audit log and package store to HTTP routes.
type Server struct {
	audit    *audit.Store
	packages *pkstore.Store
}

// New opens both local-file stores and registers routes.
func New(dataDir string) (http.Handler, error) {
	auditStore, err := audit.Open(dataDir)
	if err != nil {
		return nil, err
	}
	packageStore, err := pkstore.New(dataDir)
	if err != nil {
		return nil, err
	}

	s := &Server{audit: auditStore, packages: packageStore}
	mux := http.NewServeMux()

	mux.HandleFunc("POST /api/packages/{name}/{version}/upload", s.handleUpload)
	mux.HandleFunc("POST /api/packages/{name}/{version}/sign", s.handleSign)
	mux.HandleFunc("POST /api/packages/{name}/{version}/quarantine", s.handleQuarantine)
	mux.HandleFunc("POST /api/packages/{name}/{version}/unquarantine", s.handleUnquarantine)
	mux.HandleFunc("POST /api/packages/{name}/{version}/publish", s.handlePublish)
	mux.HandleFunc("GET /api/packages/{name}/{version}/download", s.handleDownload)
	mux.HandleFunc("GET /api/packages", s.handleList)

	mux.HandleFunc("GET /api/audit/events", s.handleAuditSearch)
	mux.HandleFunc("GET /api/audit/releases/{releaseId}", s.handleReleaseExpand)
	mux.HandleFunc("GET /api/audit/export", s.handleExport)

	return mux, nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]string{"error": code, "message": message})
}

// parseBody decodes a small JSON request body, tolerating empty bodies.
func parseBody(r *http.Request) (map[string]any, error) {
	body := make(map[string]any)
	if r.ContentLength == 0 {
		return body, nil
	}
	decoder := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	if err := decoder.Decode(&body); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return body, nil
}

// requestID reuses a client correlation id or mints a new one.
func requestID(r *http.Request) string {
	if id := r.Header.Get("X-Request-Id"); id != "" {
		return id
	}
	return idutil.New("req")
}

// record appends one audit event, capturing identity and request headers.
func (s *Server) record(r *http.Request, event audit.Event, releaseID string) audit.Event {
	event.User = r.Header.Get("X-User")
	event.Client = r.UserAgent()
	event.RequestID = requestID(r)
	event.ReleaseID = releaseID
	event.Detail = map[string]any{
		"headers": capturedHeaders(r),
	}
	stored, err := s.audit.Append(event)
	if err != nil {
		return event
	}
	return stored
}

func capturedHeaders(r *http.Request) map[string]any {
	headers := make(map[string]any, len(r.Header))
	for name, values := range r.Header {
		if len(values) == 1 {
			headers[name] = values[0]
		} else {
			copied := make([]any, len(values))
			for i, value := range values {
				copied[i] = value
			}
			headers[name] = copied
		}
	}
	return headers
}

// mergeDetail folds request body fields (e.g. reason) into the event detail.
func mergeDetail(event audit.Event, extra map[string]any) audit.Event {
	for key, value := range extra {
		event.Detail[key] = value
	}
	return event
}
