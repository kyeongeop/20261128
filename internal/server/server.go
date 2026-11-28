// Package server wires token authentication, scoped authorization, package
// storage and audit logging into an net/http handler.
package server

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strings"

	"pkgrepo/internal/audit"
	"pkgrepo/internal/repo"
	"pkgrepo/internal/scope"
	"pkgrepo/internal/token"
)

// Server holds the shared dependencies.
type Server struct {
	Tokens *token.Store
	Repo   *repo.Repo
	Audit  *audit.Logger
	Logger *log.Logger
	// MaxUploadBytes caps a single publish request body.
	MaxUploadBytes int64
}

// New builds a handler with all routes registered.
func New(tokens *token.Store, packages *repo.Repo, auditLog *audit.Logger, logger *log.Logger, maxUpload int64) *Server {
	return &Server{
		Tokens:         tokens,
		Repo:           packages,
		Audit:          auditLog,
		Logger:         logger,
		MaxUploadBytes: maxUpload,
	}
}

// Handler returns the root mux.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.handleHealth)
	mux.HandleFunc("/v1/packages/", s.handlePackages)
	return mux
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

func writeError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// bearerToken extracts the secret from Authorization: Bearer or the
// X-Repo-Token header. Both are treated identically.
func bearerToken(request *http.Request) string {
	if value := request.Header.Get("X-Repo-Token"); value != "" {
		return strings.TrimSpace(value)
	}
	value := request.Header.Get("Authorization")
	if strings.HasPrefix(strings.ToLower(value), "bearer ") {
		return strings.TrimSpace(value[len("bearer "):])
	}
	return ""
}

// coordinate is a parsed package coordinate.
type coordinate struct {
	namespace string
	name      string
	version   string
	list      bool
}

// parseCoordinate turns request paths into package coordinates:
//
//	/v1/packages/<namespace...>/<name>                      (version list)
//	/v1/packages/<namespace...>/<name>/versions/<version>  (one version)
//
// The literal "versions" segment removes the ambiguity between deep
// namespaces and a trailing name/version.
func parseCoordinate(requestPath string) (coordinate, error) {
	rest := strings.TrimPrefix(requestPath, "/v1/packages/")
	if rest == "" || strings.Contains(rest, "//") || strings.HasSuffix(rest, "/") {
		return coordinate{}, errors.New("invalid coordinate")
	}
	segments := strings.Split(rest, "/")
	if len(segments) < 2 {
		return coordinate{}, errors.New("invalid coordinate")
	}

	for i, segment := range segments {
		if segment != "versions" {
			continue
		}
		if i < 2 || i != len(segments)-2 {
			return coordinate{}, errors.New("invalid coordinate")
		}
		namespace := strings.Join(segments[:i-1], "/")
		name := segments[i-1]
		version := segments[i+1]
		if err := scope.ValidateNamespace(namespace); err != nil {
			return coordinate{}, err
		}
		if err := scope.ValidateName(name); err != nil {
			return coordinate{}, err
		}
		if err := scope.ValidateVersion(version); err != nil {
			return coordinate{}, err
		}
		return coordinate{namespace: namespace, name: name, version: version}, nil
	}

	namespace := strings.Join(segments[:len(segments)-1], "/")
	name := segments[len(segments)-1]
	if err := scope.ValidateNamespace(namespace); err != nil {
		return coordinate{}, err
	}
	if err := scope.ValidateName(name); err != nil {
		return coordinate{}, err
	}
	return coordinate{namespace: namespace, name: name, list: true}, nil
}

// authorize checks action, namespace-prefix containment and the optional
// package glob. It runs before any filesystem lookup so that denied requests
// cannot infer whether a namespace or package exists.
func authorize(record *token.Record, action, namespace, name string) error {
	if !scope.HasAction(record.Actions, action) {
		return errors.New("token action not permitted")
	}
	if !scope.PrefixMatches(record.Namespace, namespace) {
		return errors.New("namespace outside token prefix")
	}
	matches, err := scope.PatternMatches(record.PackageGlob, namespace, name)
	if err != nil {
		return err
	}
	if !matches {
		return errors.New("package pattern not permitted")
	}
	return nil
}

func (s *Server) logEvent(event audit.Event) {
	if err := s.Audit.Append(event); err != nil && s.Logger != nil {
		s.Logger.Printf("audit write failed: %v", err)
	}
}

func (s *Server) handlePackages(w http.ResponseWriter, request *http.Request) {
	coord, parseErr := parseCoordinate(request.URL.Path)

	secret := bearerToken(request)
	record, lookupErr := s.Tokens.Lookup(secret)

	base := audit.Event{
		Action:     actionForMethod(request.Method),
		Method:     request.Method,
		Path:       request.URL.Path,
		RemoteAddr: request.RemoteAddr,
	}
	if parseErr == nil {
		base.Namespace = coord.namespace
		base.Name = coord.name
		base.Version = coord.version
	}

	// Authentication first; the response is identical for missing, unknown
	// and revoked tokens.
	if lookupErr != nil {
		s.Logger.Printf("token lookup error: %v", lookupErr)
		base.Outcome, base.StatusCode, base.Reason = audit.OutcomeFailure, http.StatusInternalServerError, "internal error"
		s.logEvent(base)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if record == nil {
		base.Outcome, base.StatusCode, base.Reason = audit.OutcomeFailure, http.StatusUnauthorized, "invalid token"
		s.logEvent(base)
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	base.TokenID, base.Purpose = record.ID, record.Purpose

	if parseErr != nil {
		base.Outcome, base.StatusCode, base.Reason = audit.OutcomeFailure, http.StatusBadRequest, "invalid coordinate"
		s.logEvent(base)
		writeError(w, http.StatusBadRequest, "invalid package coordinate")
		return
	}

	switch request.Method {
	case http.MethodGet:
		s.handleRead(w, request, record, coord, base)
	case http.MethodPut:
		s.handlePublish(w, request, record, coord, base)
	case http.MethodDelete:
		s.handleRevoke(w, request, record, coord, base)
	default:
		base.Outcome, base.StatusCode, base.Reason = audit.OutcomeFailure, http.StatusMethodNotAllowed, "method not allowed"
		s.logEvent(base)
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func actionForMethod(method string) string {
	switch method {
	case http.MethodGet:
		return scope.ActionRead
	case http.MethodPut:
		return scope.ActionPublish
	case http.MethodDelete:
		return scope.ActionRevoke
	default:
		return "unknown"
	}
}

func (s *Server) deny(w http.ResponseWriter, event audit.Event, reason string) {
	event.Outcome, event.StatusCode, event.Reason = audit.OutcomeFailure, http.StatusForbidden, reason
	s.logEvent(event)
	// Single generic body: no hint about other prefixes or packages.
	writeError(w, http.StatusForbidden, "forbidden")
}

func (s *Server) handleRead(w http.ResponseWriter, request *http.Request, record *token.Record, coord coordinate, event audit.Event) {
	if err := authorize(record, scope.ActionRead, coord.namespace, coord.name); err != nil {
		s.deny(w, event, err.Error())
		return
	}
	if coord.list {
		versions, err := s.Repo.Versions(coord.namespace, coord.name)
		if err != nil {
			s.notFoundOr500(w, event, err)
			return
		}
		event.Outcome, event.StatusCode = audit.OutcomeSuccess, http.StatusOK
		s.logEvent(event)
		writeJSON(w, http.StatusOK, map[string]any{
			"namespace": coord.namespace,
			"name":      coord.name,
			"versions":  versions,
		})
		return
	}
	file, checksum, err := s.Repo.Open(coord.namespace, coord.name, coord.version)
	if err != nil {
		s.notFoundOr500(w, event, err)
		return
	}
	defer file.Close()
	w.Header().Set("Content-Type", "application/x-tar")
	w.Header().Set("X-Checksum-Sha256", checksum)
	w.WriteHeader(http.StatusOK)
	if _, err := io.Copy(w, file); err != nil {
		s.Logger.Printf("stream error: %v", err)
		return
	}
	event.Outcome, event.StatusCode = audit.OutcomeSuccess, http.StatusOK
	s.logEvent(event)
}

func (s *Server) handlePublish(w http.ResponseWriter, request *http.Request, record *token.Record, coord coordinate, event audit.Event) {
	if coord.version == "" {
		event.Outcome, event.StatusCode, event.Reason = audit.OutcomeFailure, http.StatusBadRequest, "version required"
		s.logEvent(event)
		writeError(w, http.StatusBadRequest, "package version required")
		return
	}
	if err := authorize(record, scope.ActionPublish, coord.namespace, coord.name); err != nil {
		s.deny(w, event, err.Error())
		return
	}
	body := http.MaxBytesReader(w, request.Body, s.MaxUploadBytes)
	checksum, err := s.Repo.Publish(coord.namespace, coord.name, coord.version, body)
	if err != nil {
		switch {
		case errors.Is(err, repo.ErrVersionExists):
			event.Outcome, event.StatusCode, event.Reason = audit.OutcomeFailure, http.StatusConflict, err.Error()
			s.logEvent(event)
			writeError(w, http.StatusConflict, "version already exists")
		case errors.Is(err, repo.ErrInvalidTar):
			event.Outcome, event.StatusCode, event.Reason = audit.OutcomeFailure, http.StatusBadRequest, err.Error()
			s.logEvent(event)
			writeError(w, http.StatusBadRequest, "invalid tar archive")
		default:
			event.Outcome, event.StatusCode, event.Reason = audit.OutcomeFailure, http.StatusInternalServerError, "internal error"
			s.logEvent(event)
			writeError(w, http.StatusInternalServerError, "internal error")
		}
		return
	}
	event.Outcome, event.StatusCode = audit.OutcomeSuccess, http.StatusCreated
	s.logEvent(event)
	writeJSON(w, http.StatusCreated, map[string]string{
		"namespace": coord.namespace,
		"name":      coord.name,
		"version":   coord.version,
		"sha256":    checksum,
	})
}

func (s *Server) handleRevoke(w http.ResponseWriter, request *http.Request, record *token.Record, coord coordinate, event audit.Event) {
	if coord.version == "" {
		event.Outcome, event.StatusCode, event.Reason = audit.OutcomeFailure, http.StatusBadRequest, "version required"
		s.logEvent(event)
		writeError(w, http.StatusBadRequest, "package version required")
		return
	}
	if err := authorize(record, scope.ActionRevoke, coord.namespace, coord.name); err != nil {
		s.deny(w, event, err.Error())
		return
	}
	if err := s.Repo.Revoke(coord.namespace, coord.name, coord.version); err != nil {
		s.notFoundOr500(w, event, err)
		return
	}
	event.Outcome, event.StatusCode = audit.OutcomeSuccess, http.StatusOK
	s.logEvent(event)
	writeJSON(w, http.StatusOK, map[string]string{
		"namespace": coord.namespace,
		"name":      coord.name,
		"version":   coord.version,
		"status":    "revoked",
	})
}

// notFoundOr500 maps storage errors. Authorization has already happened, so
// a 404 here only reveals the state of the coordinate the client itself named.
func (s *Server) notFoundOr500(w http.ResponseWriter, event audit.Event, err error) {
	if errors.Is(err, repo.ErrNotFound) || errors.Is(err, repo.ErrYanked) {
		event.Outcome, event.StatusCode, event.Reason = audit.OutcomeFailure, http.StatusNotFound, err.Error()
		s.logEvent(event)
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	event.Outcome, event.StatusCode, event.Reason = audit.OutcomeFailure, http.StatusInternalServerError, "internal error"
	s.logEvent(event)
	writeError(w, http.StatusInternalServerError, "internal error")
}
