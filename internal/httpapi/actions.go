package httpapi

import (
	"net/http"
	"strconv"

	"example.com/internal-package-repository/internal/repository"
)

type reasonRequest struct {
	Reason string `json:"reason"`
}

type overrideRequest struct {
	Version string `json:"version"`
	Reason  string `json:"reason"`
}

func (s *Server) handleQuarantine(writer http.ResponseWriter, request *http.Request) {
	principal, ok := s.authorize(writer, request, PermissionQuarantine)
	if !ok {
		return
	}
	var body reasonRequest
	if err := decodeJSON(writer, request, &body); err != nil {
		writeAPIError(writer, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	info, err := s.store.Quarantine(request.PathValue("name"), principal.ID, body.Reason)
	if err != nil {
		writeRepositoryError(writer, err)
		return
	}
	writeJSON(writer, http.StatusOK, info)
}

func (s *Server) handleUnquarantine(writer http.ResponseWriter, request *http.Request) {
	principal, ok := s.authorize(writer, request, PermissionUnquarantine)
	if !ok {
		return
	}
	var body reasonRequest
	if err := decodeJSON(writer, request, &body); err != nil {
		writeAPIError(writer, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	info, err := s.store.Unquarantine(request.PathValue("name"), principal.ID, body.Reason)
	if err != nil {
		writeRepositoryError(writer, err)
		return
	}
	writeJSON(writer, http.StatusOK, info)
}

func (s *Server) handleAdminOverride(writer http.ResponseWriter, request *http.Request) {
	principal, ok := s.authorize(writer, request, PermissionAdminOverride)
	if !ok {
		return
	}
	var body overrideRequest
	if err := decodeJSON(writer, request, &body); err != nil {
		writeAPIError(writer, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if body.Version == "" {
		writeAPIError(writer, http.StatusBadRequest, string(repository.CodeInvalidVersion),
			"version is required")
		return
	}

	archive, err := s.store.AdminOverride(
		request.PathValue("name"), body.Version, principal.ID, body.Reason)
	if err != nil {
		writeRepositoryError(writer, err)
		return
	}

	writer.Header().Set("Content-Type", "application/x-tar")
	writer.Header().Set("Content-Disposition", `attachment; filename="`+archive.Filename+`"`)
	writer.Header().Set("Content-Length", strconv.Itoa(len(archive.Data)))
	writer.Header().Set("X-Checksum-Sha256", archive.SHA256)
	writer.Header().Set("X-Admin-Override", "audited")
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(archive.Data)
}
