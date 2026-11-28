package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"fileshare/internal/timeline"
	"fileshare/web"
)

// Server wires the timeline store to net/http handlers. The detail page is
// injected so tests can use a stub while the binary embeds the real one.
type Server struct {
	Store      *timeline.Store
	DetailPage []byte
	IndexPage  []byte
}

// NewMux registers every route on a fresh mux (Go 1.22+ method-aware patterns).
func (s *Server) NewMux() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/files", s.listFiles)
	mux.HandleFunc("POST /api/files", s.createFile)
	mux.HandleFunc("GET /api/files/{id}", s.getFile)
	mux.HandleFunc("GET /api/files/{id}/versions", s.listVersions)
	mux.HandleFunc("POST /api/files/{id}/versions", s.addVersion)
	mux.HandleFunc("GET /api/files/{id}/timeline", s.getTimeline)
	mux.HandleFunc("POST /api/files/{id}/events", s.ingestEvent)
	mux.HandleFunc("DELETE /api/files/{id}/events/{key}", s.deleteEvent)
	mux.HandleFunc("GET /files/{id}", s.detailPage)
	mux.Handle("GET /static/", http.FileServerFS(web.Static))
	mux.HandleFunc("GET /", s.indexPage)
	return mux
}

type errorBody struct {
	Error string `json:"error"`
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, errorBody{Error: err.Error()})
}

func mapStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, timeline.ErrNotFound):
		writeError(w, http.StatusNotFound, err)
	case errors.Is(err, timeline.ErrEventTombstoned):
		writeError(w, http.StatusConflict, err)
	default:
		writeError(w, http.StatusBadRequest, err)
	}
}

func (s *Server) listFiles(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.Store.ListFiles())
}

type createFileRequest struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	OwnerID string `json:"owner_id"`
}

func (s *Server) createFile(w http.ResponseWriter, r *http.Request) {
	var req createFileRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if strings.TrimSpace(req.Name) == "" || strings.TrimSpace(req.Path) == "" ||
		strings.TrimSpace(req.OwnerID) == "" {
		writeError(w, http.StatusBadRequest, errors.New("name, path and owner_id are required"))
		return
	}
	meta, event, err := s.Store.CreateFile(req.Name, req.Path, req.OwnerID, time.Now().UTC())
	if err != nil {
		mapStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"file": meta, "event": event})
}

func (s *Server) getFile(w http.ResponseWriter, r *http.Request) {
	meta, err := s.Store.GetFile(r.PathValue("id"))
	if err != nil {
		mapStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, meta)
}

func (s *Server) listVersions(w http.ResponseWriter, r *http.Request) {
	versions, err := s.Store.Versions(r.PathValue("id"))
	if err != nil {
		mapStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, versions)
}

type addVersionRequest struct {
	Label string `json:"label"`
}

func (s *Server) addVersion(w http.ResponseWriter, r *http.Request) {
	var req addVersionRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	version, err := s.Store.AddVersion(r.PathValue("id"), req.Label, time.Now().UTC())
	if err != nil {
		mapStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, version)
}

func (s *Server) getTimeline(w http.ResponseWriter, r *http.Request) {
	filter, err := parseFilter(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	events, err := s.Store.Timeline(r.PathValue("id"), filter)
	if err != nil {
		mapStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, events)
}

func parseFilter(r *http.Request) (timeline.Filter, error) {
	q := r.URL.Query()
	filter := timeline.Filter{ActorID: strings.TrimSpace(q.Get("actor_id"))}
	if raw := strings.TrimSpace(q.Get("action")); raw != "" {
		action := timeline.Action(raw)
		valid := false
		for _, candidate := range timeline.AllActions {
			if candidate == action {
				valid = true
				break
			}
		}
		if !valid {
			return filter, errors.New("unknown action filter: " + raw)
		}
		filter.Action = action
	}
	if raw := strings.TrimSpace(q.Get("from")); raw != "" {
		from, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return filter, errors.New("from must be RFC3339, e.g. 2026-11-28T00:00:00Z")
		}
		filter.From = from
	}
	if raw := strings.TrimSpace(q.Get("to")); raw != "" {
		to, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return filter, errors.New("to must be RFC3339, e.g. 2026-11-28T23:59:59Z")
		}
		filter.To = to
	}
	if !filter.From.IsZero() && !filter.To.IsZero() && filter.To.Before(filter.From) {
		return filter, errors.New("to must not be before from")
	}
	return filter, nil
}

func (s *Server) ingestEvent(w http.ResponseWriter, r *http.Request) {
	var in timeline.EventInput
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	in.FileID = r.PathValue("id")
	result, err := s.Store.Ingest(in)
	if err != nil {
		mapStoreError(w, err)
		return
	}
	status := http.StatusCreated
	if result.Duplicate {
		status = http.StatusOK
	}
	writeJSON(w, status, map[string]any{
		"event":     result.Event,
		"duplicate": result.Duplicate,
	})
}

func (s *Server) deleteEvent(w http.ResponseWriter, r *http.Request) {
	if err := s.Store.DeleteEvent(r.PathValue("key")); err != nil {
		mapStoreError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	limited := http.MaxBytesReader(w, r.Body, 1<<20)
	decoder := json.NewDecoder(limited)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return errors.New("invalid JSON body: " + err.Error())
	}
	return nil
}

func (s *Server) detailPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(s.DetailPage)
}

func (s *Server) indexPage(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(s.IndexPage)
}
