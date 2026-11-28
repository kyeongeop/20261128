package httpapi

import (
	"encoding/json"
	"net/http"

	"example.com/internal-package-repository/internal/repository"
)

type Server struct {
	store *repository.Store
}

func NewHandler(store *repository.Store) http.Handler {
	server := &Server{store: store}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", server.handleHealth)
	mux.HandleFunc("PUT /api/v1/packages/{name}/versions/{version}", server.handlePublish)
	mux.HandleFunc("GET /api/v1/packages/{name}/versions/{version}", server.handleVersion)
	mux.HandleFunc("GET /api/v1/packages/{name}/versions/{version}/download", server.handleStableDownload)
	mux.HandleFunc("GET /api/v1/packages/{name}/versions/{version}/download/stable", server.handleStableDownload)
	mux.HandleFunc("GET /api/v1/packages/{name}/versions/{version}/download/candidate", server.handleCandidateDownload)
	mux.HandleFunc("GET /api/v1/packages/{name}/versions/{version}/candidate/download", server.handleCandidateDownload)
	mux.HandleFunc("GET /api/v1/packages/{name}/download", server.handleLatestStableDownload)
	mux.HandleFunc("GET /api/v1/packages/{name}", server.handlePackage)
	mux.HandleFunc("GET /api/v1/channels/stable", server.handleStableChannel)
	mux.HandleFunc("GET /api/v1/releases/stable", server.handleStableChannel)
	mux.HandleFunc("GET /api/v1/packages/{name}/versions/{version}/release", server.handleReleasePage)
	mux.HandleFunc("GET /releases/{name}", server.handleLatestReleasePage)
	mux.HandleFunc("GET /releases/{name}/{version}", server.handleReleasePage)

	return withSecurityHeaders(mux)
}

func withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("X-Content-Type-Options", "nosniff")
		writer.Header().Set("Referrer-Policy", "no-referrer")
		writer.Header().Set("Cache-Control", "no-store")
		writer.Header().Set("Content-Security-Policy",
			"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'")
		next.ServeHTTP(writer, request)
	})
}

func (s *Server) handleHealth(writer http.ResponseWriter, _ *http.Request) {
	writeJSON(writer, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handlePackage(writer http.ResponseWriter, request *http.Request) {
	info, err := s.store.Package(request.PathValue("name"))
	if err != nil {
		writeRepositoryError(writer, err)
		return
	}
	writeJSON(writer, http.StatusOK, info)
}

func (s *Server) handleVersion(writer http.ResponseWriter, request *http.Request) {
	info, err := s.store.Version(request.PathValue("name"), request.PathValue("version"))
	if err != nil {
		writeRepositoryError(writer, err)
		return
	}
	writeJSON(writer, http.StatusOK, info)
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
		repository.CodeInvalidArchive, repository.CodeInvalidMetadata:
		status = http.StatusBadRequest
		code = string(repository.ErrorCodeOf(err))
	case repository.CodeArchiveTooLarge:
		status = http.StatusRequestEntityTooLarge
		code = string(repository.CodeArchiveTooLarge)
	case repository.CodeNotFound:
		status = http.StatusNotFound
		code = string(repository.CodeNotFound)
	case repository.CodeAlreadyExists, repository.CodeNotStable:
		status = http.StatusConflict
		code = string(repository.ErrorCodeOf(err))
	}
	writeAPIError(writer, status, code, err.Error())
}

func actorOf(request *http.Request) string {
	actor := request.Header.Get("X-Actor")
	if actor == "" {
		return "anonymous"
	}
	return actor
}
