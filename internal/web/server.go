package web

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"enterpriseidentity/internal/identity"
	"enterpriseidentity/internal/samlmeta"
)

const maxMetadataBytes = 10 << 20

//go:embed console.html console.css console.js
var consoleAssets embed.FS

type Server struct {
	store *identity.Store
	now   func() time.Time
}

func NewServer(store *identity.Store) http.Handler {
	return NewServerWithClock(store, time.Now)
}

func NewServerWithClock(store *identity.Store, now func() time.Time) http.Handler {
	if now == nil {
		now = time.Now
	}
	server := &Server{store: store, now: now}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", server.console)
	mux.HandleFunc("GET /console", server.console)
	mux.HandleFunc("GET /console.css", server.asset("console.css", "text/css; charset=utf-8"))
	mux.HandleFunc("GET /console.js", server.asset("console.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /healthz", server.health)
	mux.HandleFunc("POST /api/v1/saml/metadata", server.importMetadata)
	mux.HandleFunc("GET /api/v1/saml/configurations", server.listConfigurations)
	mux.HandleFunc("GET /api/v1/saml/configurations/{entityID}", server.getConfiguration)
	mux.HandleFunc("GET /api/v1/saml/trust", server.checkTrust)
	return securityHeaders(mux)
}

func (s *Server) console(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && r.URL.Path != "/console" {
		http.NotFound(w, r)
		return
	}
	data, err := consoleAssets.ReadFile("console.html")
	if err != nil {
		http.Error(w, "console unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(data)
}

func (s *Server) asset(name, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		data, err := consoleAssets.ReadFile(name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Cache-Control", "public, max-age=300")
		_, _ = w.Write(data)
	}
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) importMetadata(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxMetadataBytes)
	data, err := readMetadataInput(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	metadata, err := samlmeta.Parse(data)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	result, err := s.store.Import(metadata)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) listConfigurations(w http.ResponseWriter, r *http.Request) {
	configurations, err := s.store.List()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"configurations": configurations,
		"generated_at":   s.now().UTC(),
	})
}

func (s *Server) getConfiguration(w http.ResponseWriter, r *http.Request) {
	entityID := r.PathValue("entityID")
	configuration, err := s.store.Get(entityID)
	if err != nil {
		writeError(w, http.StatusNotFound, err)
		return
	}
	writeJSON(w, http.StatusOK, configuration)
}

func (s *Server) checkTrust(w http.ResponseWriter, r *http.Request) {
	entityID := strings.TrimSpace(r.URL.Query().Get("entity_id"))
	fingerprint := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("certificate_fingerprint")))
	if entityID == "" || fingerprint == "" {
		writeError(w, http.StatusBadRequest, errors.New("entity_id and certificate_fingerprint are required"))
		return
	}
	accepted, err := s.store.AcceptsCertificate(entityID, fingerprint)
	if err != nil {
		writeError(w, http.StatusNotFound, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"entity_id":               entityID,
		"certificate_fingerprint": fingerprint,
		"accepted":                accepted,
		"checked_at":              s.now().UTC(),
	})
}

func readMetadataInput(r *http.Request) ([]byte, error) {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil && strings.TrimSpace(r.Header.Get("Content-Type")) != "" {
		return nil, fmt.Errorf("invalid Content-Type: %w", err)
	}

	switch mediaType {
	case "multipart/form-data":
		if err := r.ParseMultipartForm(maxMetadataBytes); err != nil {
			return nil, fmt.Errorf("parse metadata upload: %w", err)
		}
		if r.MultipartForm != nil {
			defer r.MultipartForm.RemoveAll()
		}
		if value := strings.TrimSpace(r.FormValue("metadata")); value != "" {
			if len(value) > maxMetadataBytes {
				return nil, errors.New("metadata exceeds 10 MiB limit")
			}
			return []byte(value), nil
		}
		file, _, err := r.FormFile("file")
		if err != nil {
			return nil, errors.New("multipart metadata field or file part is required")
		}
		defer file.Close()
		data, err := io.ReadAll(io.LimitReader(file, maxMetadataBytes+1))
		if err != nil {
			return nil, fmt.Errorf("read metadata upload: %w", err)
		}
		if len(data) > maxMetadataBytes {
			return nil, errors.New("metadata exceeds 10 MiB limit")
		}
		return data, nil
	case "application/json":
		var payload struct {
			Metadata string `json:"metadata"`
			XML      string `json:"xml"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, maxMetadataBytes+1)).Decode(&payload); err != nil {
			return nil, fmt.Errorf("decode metadata JSON: %w", err)
		}
		value := strings.TrimSpace(payload.Metadata)
		if value == "" {
			value = strings.TrimSpace(payload.XML)
		}
		if value == "" {
			return nil, errors.New("JSON metadata field is required")
		}
		if len(value) > maxMetadataBytes {
			return nil, errors.New("metadata exceeds 10 MiB limit")
		}
		return []byte(value), nil
	case "application/x-www-form-urlencoded":
		if err := r.ParseForm(); err != nil {
			return nil, fmt.Errorf("parse metadata form: %w", err)
		}
		value := strings.TrimSpace(r.FormValue("metadata"))
		if value == "" {
			value = strings.TrimSpace(r.FormValue("xml"))
		}
		if value == "" {
			return nil, errors.New("form metadata field is required")
		}
		if len(value) > maxMetadataBytes {
			return nil, errors.New("metadata exceeds 10 MiB limit")
		}
		return []byte(value), nil
	}

	data, err := io.ReadAll(io.LimitReader(r.Body, maxMetadataBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read metadata: %w", err)
	}
	if len(data) > maxMetadataBytes {
		return nil, errors.New("metadata exceeds 10 MiB limit")
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil, errors.New("SAML metadata is empty")
	}
	return data, nil
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]string{"error": err.Error()})
}
