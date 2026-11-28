package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"

	"example.com/internal-package-repository/internal/repository"
)

const maxJSONBody int64 = 64 << 10

type Server struct {
	store          *repository.Store
	authorizer     Authorizer
	maxArchiveSize int64
}

func NewHandler(store *repository.Store, authorizer Authorizer) http.Handler {
	if authorizer == nil {
		authorizer = NewRoleAuthorizer()
	}
	server := &Server{
		store:          store,
		authorizer:     authorizer,
		maxArchiveSize: repository.MaxArchiveSize,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", server.handleHealth)
	mux.HandleFunc("PUT /api/v1/packages/{name}/versions/{version}", server.handlePublish)
	mux.HandleFunc("GET /api/v1/packages/{name}/versions/{version}/download", server.handleDownload)
	mux.HandleFunc("GET /api/v1/packages/{name}", server.handlePackage)
	mux.HandleFunc("POST /api/v1/packages/{name}/quarantine", server.handleQuarantine)
	mux.HandleFunc("POST /api/v1/packages/{name}/unquarantine", server.handleUnquarantine)
	mux.HandleFunc("GET /api/v1/packages/{name}/evidence", server.handleEvidence)
	mux.HandleFunc("POST /api/v1/packages/{name}/admin-override", server.handleAdminOverride)

	return withSecurityHeaders(mux)
}

func withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("X-Content-Type-Options", "nosniff")
		writer.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(writer, request)
	})
}

func (s *Server) handleHealth(writer http.ResponseWriter, _ *http.Request) {
	writeJSON(writer, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handlePublish(writer http.ResponseWriter, request *http.Request) {
	principal, ok := s.authorize(writer, request, PermissionPublish)
	if !ok {
		return
	}

	body := http.MaxBytesReader(writer, request.Body, s.maxArchiveSize+1)
	data, err := io.ReadAll(body)
	if err != nil {
		var maxBytesError *http.MaxBytesError
		if errors.As(err, &maxBytesError) {
			writeAPIError(writer, http.StatusRequestEntityTooLarge, string(repository.CodeArchiveTooLarge),
				"archive exceeds the 64 MiB limit")
			return
		}
		writeAPIError(writer, http.StatusBadRequest, "invalid_request", "could not read archive")
		return
	}

	name := request.PathValue("name")
	version := request.PathValue("version")
	info, err := s.store.Publish(name, version, principal.ID, data)
	if err != nil {
		writeRepositoryError(writer, err)
		return
	}

	writer.Header().Set("Location", "/api/v1/packages/"+name+"/versions/"+version)
	writer.Header().Set("X-Checksum-Sha256", info.Archive.SHA256)
	writeJSON(writer, http.StatusCreated, map[string]any{
		"package": name,
		"version": info,
	})
}

func (s *Server) handleDownload(writer http.ResponseWriter, request *http.Request) {
	name := request.PathValue("name")
	version := request.PathValue("version")
	archive, err := s.store.Download(name, version)
	if err != nil {
		if repository.ErrorCodeOf(err) == repository.CodeQuarantined {
			s.writeQuarantineBlock(writer, name)
			return
		}
		writeRepositoryError(writer, err)
		return
	}

	writer.Header().Set("Content-Type", "application/x-tar")
	writer.Header().Set("Content-Disposition", `attachment; filename="`+archive.Filename+`"`)
	writer.Header().Set("Content-Length", strconv.Itoa(len(archive.Data)))
	writer.Header().Set("X-Checksum-Sha256", archive.SHA256)
	writer.Header().Set("ETag", `"`+archive.SHA256+`"`)
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(archive.Data)
}

func (s *Server) handlePackage(writer http.ResponseWriter, request *http.Request) {
	info, err := s.store.Package(request.PathValue("name"))
	if err != nil {
		writeRepositoryError(writer, err)
		return
	}
	writeJSON(writer, http.StatusOK, info)
}

func (s *Server) writeQuarantineBlock(writer http.ResponseWriter, name string) {
	response := map[string]any{
		"error":   string(repository.CodeQuarantined),
		"message": "Package " + name + " is quarantined. Downloads are disabled while security review is in progress.",
		"package": name,
		"status":  repository.StatusQuarantined,
	}
	if info, err := s.store.Package(name); err == nil && info.Quarantine != nil {
		response["quarantine"] = info.Quarantine
	}
	writeJSON(writer, http.StatusGone, response)
}

func (s *Server) authorize(writer http.ResponseWriter, request *http.Request, permission Permission) (Principal, bool) {
	principal, err := s.authorizer.Authorize(request, permission)
	if err == nil {
		return principal, true
	}
	switch {
	case errors.Is(err, ErrUnauthenticated):
		writeAPIError(writer, http.StatusUnauthorized, "unauthenticated",
			"provide X-Actor and a recognized X-Role")
	case errors.Is(err, ErrForbidden):
		writeAPIError(writer, http.StatusForbidden, "forbidden", "permission denied")
	default:
		writeAPIError(writer, http.StatusInternalServerError, "authorization_failed",
			"authorization service failed")
	}
	return Principal{}, false
}

type errorResponse struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

func writeAPIError(writer http.ResponseWriter, status int, code, message string) {
	writeJSON(writer, status, errorResponse{Error: code, Message: message})
}

func writeJSON(writer http.ResponseWriter, status int, value any) {
	writer.Header().Set("Content-Type", "application/json; charset=utf-8")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(value)
}

func writeRepositoryError(writer http.ResponseWriter, err error) {
	status := http.StatusInternalServerError
	code := "internal_error"
	switch repository.ErrorCodeOf(err) {
	case repository.CodeInvalidName, repository.CodeInvalidVersion,
		repository.CodeInvalidArchive, repository.CodeReasonRequired:
		status = http.StatusBadRequest
		code = string(repository.ErrorCodeOf(err))
	case repository.CodeArchiveTooLarge:
		status = http.StatusRequestEntityTooLarge
		code = string(repository.CodeArchiveTooLarge)
	case repository.CodeNotFound:
		status = http.StatusNotFound
		code = string(repository.CodeNotFound)
	case repository.CodeAlreadyExists, repository.CodeAlreadyQuarantined,
		repository.CodeNotQuarantined:
		status = http.StatusConflict
		code = string(repository.ErrorCodeOf(err))
	case repository.CodeQuarantined:
		status = http.StatusLocked
		code = string(repository.CodeQuarantined)
	}
	writeAPIError(writer, status, code, err.Error())
}

func decodeJSON(writer http.ResponseWriter, request *http.Request, target any) error {
	body := http.MaxBytesReader(writer, request.Body, maxJSONBody)
	decoder := json.NewDecoder(body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("request body must contain one JSON object")
	}
	return nil
}
