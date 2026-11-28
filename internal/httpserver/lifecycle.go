package httpserver

import (
	"errors"
	"fmt"
	"net/http"

	"pkgsrv/internal/audit"
	"pkgsrv/internal/idutil"
	"pkgsrv/internal/pkstore"
)

func (s *Server) handleUpload(w http.ResponseWriter, r *http.Request) {
	pkgName := r.PathValue("name")
	version := r.PathValue("version")

	r.Body = http.MaxBytesReader(w, r.Body, maxUploadBytes)
	releaseID := idutil.New("rel")

	meta, err := s.packages.Save(pkgName, version, releaseID, r.Header.Get("X-User"), r.Body)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, pkstore.ErrInvalidTar) {
			status = http.StatusUnsupportedMediaType
		}
		writeError(w, status, "invalid_upload", err.Error())
		return
	}

	event := s.record(r, audit.Event{
		Action:  audit.ActionUpload,
		Package: pkgName,
		Version: version,
		Detail: map[string]any{
			"sha256":    meta.SHA256,
			"size":      meta.Size,
			"state":     meta.State,
			"releaseId": releaseID,
		},
	}, releaseID)

	w.Header().Set("X-Request-Id", event.RequestID)
	w.Header().Set("X-Release-Id", releaseID)
	writeJSON(w, http.StatusCreated, map[string]any{"meta": meta, "event": audit.Redact(event)})
}

func (s *Server) handleSign(w http.ResponseWriter, r *http.Request) {
	body, _ := parseBody(r)
	s.transition(w, r, audit.ActionSign, pkstore.StateSigned, body)
}

func (s *Server) handleQuarantine(w http.ResponseWriter, r *http.Request) {
	body, _ := parseBody(r)
	s.transition(w, r, audit.ActionQuarantine, pkstore.StateQuarantined, body)
}

func (s *Server) handleUnquarantine(w http.ResponseWriter, r *http.Request) {
	body, _ := parseBody(r)
	s.transition(w, r, audit.ActionUnquarantine, pkstore.StateUploaded, body)
}

func (s *Server) handlePublish(w http.ResponseWriter, r *http.Request) {
	body, _ := parseBody(r)
	s.transition(w, r, audit.ActionPublish, pkstore.StatePublished, body)
}

func (s *Server) transition(w http.ResponseWriter, r *http.Request, action, newState string, body map[string]any) {
	pkgName := r.PathValue("name")
	version := r.PathValue("version")

	meta, err := s.packages.Get(pkgName, version)
	if errors.Is(err, pkstore.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}

	fromState := meta.State
	meta, err = s.packages.SetState(pkgName, version, newState)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}

	event := audit.Event{
		Action:  action,
		Package: pkgName,
		Version: version,
		Detail: map[string]any{
			"fromState": fromState,
			"toState":   newState,
			"sha256":    meta.SHA256,
		},
	}
	event = mergeDetail(event, body)
	stored := s.record(r, event, meta.ReleaseID)

	w.Header().Set("X-Request-Id", stored.RequestID)
	w.Header().Set("X-Release-Id", meta.ReleaseID)
	writeJSON(w, http.StatusOK, map[string]any{"meta": meta, "event": audit.Redact(stored)})
}

func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request) {
	pkgName := r.PathValue("name")
	version := r.PathValue("version")

	file, meta, err := s.packages.OpenBlob(pkgName, version)
	if errors.Is(err, pkstore.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}
	defer file.Close()

	stored := s.record(r, audit.Event{
		Action:  audit.ActionDownload,
		Package: pkgName,
		Version: version,
		Detail: map[string]any{
			"sha256": meta.SHA256,
			"size":   meta.Size,
			"state":  meta.State,
		},
	}, meta.ReleaseID)

	w.Header().Set("X-Request-Id", stored.RequestID)
	w.Header().Set("Content-Type", "application/x-tar")
	w.Header().Set("Content-Disposition",
		fmt.Sprintf(`attachment; filename="%s@%s.tar"`, pkgName, version))
	http.ServeContent(w, r, pkgName+"@"+version+".tar", meta.UploadedAt, file)
}

func (s *Server) handleList(w http.ResponseWriter, r *http.Request) {
	metas, err := s.packages.List()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"packages": metas})
}
