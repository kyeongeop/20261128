package callback

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
)

// LoadWhitelistFile reads whitelist rules from a JSON fixture file with
// the shape {"entries": [{"host": "...", "mode": "exact|subdomain"}]}.
func LoadWhitelistFile(path string) (*Whitelist, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read whitelist: %w", err)
	}
	var doc struct {
		Entries []WhitelistEntry `json:"entries"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse whitelist %s: %w", path, err)
	}
	return NewWhitelist(doc.Entries)
}

// Server exposes the console API over net/http.
type Server struct {
	svc *Service
	mux *http.ServeMux
}

// NewServer registers the routes for the given service.
func NewServer(svc *Service) *Server {
	s := &Server{svc: svc, mux: http.NewServeMux()}
	s.mux.HandleFunc("GET /api/whitelist", s.handleWhitelist)
	s.mux.HandleFunc("GET /api/apps", s.handleListApps)
	s.mux.HandleFunc("POST /api/apps", s.handleRegister)
	s.mux.HandleFunc("POST /api/apps/{id}/redirects:prepare", s.handlePrepareUpdate)
	s.mux.HandleFunc("POST /api/apps/{id}/redirects:confirm", s.handleConfirmUpdate)
	s.mux.HandleFunc("GET /api/apps/{id}/audits", s.handleAudits)
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

type registerRequest struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	RedirectURIs []string `json:"redirect_uris"`
	Actor        string   `json:"actor,omitempty"`
}

type updateRequest struct {
	RedirectURIs []string `json:"redirect_uris"`
	Actor        string   `json:"actor,omitempty"`
}

type confirmRequest struct {
	Token string `json:"token"`
}

type errorResponse struct {
	Error string `json:"error"`
}

func (s *Server) handleWhitelist(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"entries": s.svc.Whitelist().Entries(),
	})
}

func (s *Server) handleListApps(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"apps": s.svc.store.ListApps()})
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req registerRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	app, results, err := s.svc.Register(req.ID, req.Name, req.RedirectURIs, req.Actor)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, ErrNotWhitelisted) {
			status = http.StatusForbidden
		}
		writeJSON(w, status, map[string]any{
			"error":   err.Error(),
			"results": results,
		})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"app":     app,
		"results": results,
	})
}

func (s *Server) handlePrepareUpdate(w http.ResponseWriter, r *http.Request) {
	var req updateRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	change, err := s.svc.PrepareUpdate(r.PathValue("id"), req.RedirectURIs, req.Actor)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, ErrNotWhitelisted) {
			status = http.StatusForbidden
		}
		writeError(w, status, err)
		return
	}
	writeJSON(w, http.StatusOK, change)
}

func (s *Server) handleConfirmUpdate(w http.ResponseWriter, r *http.Request) {
	var req confirmRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	app, audit, err := s.svc.ConfirmUpdate(r.PathValue("id"), req.Token)
	if err != nil {
		writeError(w, http.StatusConflict, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"app":   app,
		"audit": audit,
	})
}

func (s *Server) handleAudits(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var out []AuditRecord
	for _, a := range s.svc.store.Audits() {
		if a.AppID == id {
			out = append(out, a)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"audits": out})
}

func decodeJSON(r *http.Request, v any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, errorResponse{Error: err.Error()})
}
