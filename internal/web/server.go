package web

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"net/http"
	"strings"

	"sharedfolders/internal/store"
)

//go:embed templates/*.html
var templateFiles embed.FS

type Server struct {
	store     *store.Store
	templates *template.Template
}

func New(data *store.Store) (*Server, error) {
	funcs := template.FuncMap{
		"roleLabel": roleLabel,
		"roleOptions": func() []string {
			return []string{store.RoleViewer, store.RoleEditor, store.RoleManager, store.RoleNone}
		},
		"sourceLabel": sourceLabel,
		"rawJSON": func(value any) template.JS {
			data, _ := json.Marshal(value)
			return template.JS(data)
		},
	}
	templates, err := template.New("pages").Funcs(funcs).ParseFS(templateFiles, "templates/*.html")
	if err != nil {
		return nil, fmt.Errorf("parse templates: %w", err)
	}
	return &Server{store: data, templates: templates}, nil
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", s.handleIndex)
	mux.HandleFunc("GET /nodes/{id}/permissions", s.handlePermissionPage)
	mux.HandleFunc("POST /nodes/{id}/permissions", s.handlePermissionForm)
	mux.HandleFunc("POST /nodes/{id}/move", s.handleMoveForm)

	mux.HandleFunc("GET /api/health", s.apiHealth)
	mux.HandleFunc("GET /api/users", s.apiUsers)
	mux.HandleFunc("POST /api/users", s.apiCreateUser)
	mux.HandleFunc("GET /api/tree", s.apiTree)
	mux.HandleFunc("GET /api/nodes", s.apiNodes)
	mux.HandleFunc("POST /api/nodes", s.apiCreateNode)
	mux.HandleFunc("GET /api/nodes/{id}", s.apiNode)
	mux.HandleFunc("DELETE /api/nodes/{id}", s.apiDeleteNode)
	mux.HandleFunc("POST /api/nodes/{id}/move", s.apiMoveNode)
	mux.HandleFunc("GET /api/nodes/{id}/permissions", s.apiPermissions)
	mux.HandleFunc("PUT /api/nodes/{id}/permissions", s.apiReplacePermissions)
	mux.HandleFunc("PATCH /api/nodes/{id}/permissions/{userID}", s.apiSetPermission)
	mux.HandleFunc("DELETE /api/nodes/{id}/permissions/{userID}", s.apiDeletePermission)
	mux.HandleFunc("GET /api/", s.apiNotFound)
	return securityHeaders(mux)
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "same-origin")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) apiHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) apiNotFound(w http.ResponseWriter, _ *http.Request) {
	writeAPIError(w, http.StatusNotFound, "not_found", "API route not found")
}

func (s *Server) apiUsers(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"users": s.store.Users()})
}

func (s *Server) apiCreateUser(w http.ResponseWriter, r *http.Request) {
	var input store.CreateUserInput
	if !decodeJSON(w, r, &input) {
		return
	}
	user, err := s.store.CreateUser(input)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, user)
}

func (s *Server) apiTree(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"tree": s.store.Tree()})
}

func (s *Server) apiNodes(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"nodes": s.store.Nodes()})
}

func (s *Server) apiNode(w http.ResponseWriter, r *http.Request) {
	node, err := s.store.Node(r.PathValue("id"))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, node)
}

func (s *Server) apiCreateNode(w http.ResponseWriter, r *http.Request) {
	var input store.CreateNodeInput
	if !decodeJSON(w, r, &input) {
		return
	}
	node, err := s.store.CreateNode(input)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, node)
}

func (s *Server) apiDeleteNode(w http.ResponseWriter, r *http.Request) {
	if err := s.store.DeleteNode(r.PathValue("id")); err != nil {
		writeStoreError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) apiMoveNode(w http.ResponseWriter, r *http.Request) {
	var input store.MoveNodeInput
	if !decodeJSON(w, r, &input) {
		return
	}
	node, err := s.store.MoveNode(r.PathValue("id"), input.ParentID)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	permissions, err := s.store.ResolvePermissions(node.ID)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"node":        node,
		"permissions": permissions,
	})
}

func (s *Server) apiPermissions(w http.ResponseWriter, r *http.Request) {
	permissions, err := s.store.ResolvePermissions(r.PathValue("id"))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, permissions)
}

func (s *Server) apiReplacePermissions(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Entries []store.Grant `json:"entries"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	permissions, err := s.store.SetPermissions(r.PathValue("id"), input.Entries)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, permissions)
}

func (s *Server) apiSetPermission(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Role string `json:"role"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	permissions, err := s.store.SetPermission(r.PathValue("id"), r.PathValue("userID"), input.Role)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, permissions)
}

func (s *Server) apiDeletePermission(w http.ResponseWriter, r *http.Request) {
	permissions, err := s.store.DeletePermission(r.PathValue("id"), r.PathValue("userID"))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, permissions)
}

func decodeJSON(w http.ResponseWriter, r *http.Request, destination any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return false
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeAPIError(w, http.StatusBadRequest, "invalid_json", "request body must contain one JSON object")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(value); err != nil {
		log.Printf("write JSON response: %v", err)
	}
}

func writeAPIError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]string{"code": code, "message": message},
	})
}

func writeStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeAPIError(w, http.StatusNotFound, "not_found", err.Error())
	case errors.Is(err, store.ErrConflict):
		writeAPIError(w, http.StatusConflict, "conflict", err.Error())
	case errors.Is(err, store.ErrInvalid):
		writeAPIError(w, http.StatusBadRequest, "invalid", err.Error())
	case errors.Is(err, store.ErrProtected):
		writeAPIError(w, http.StatusForbidden, "protected", err.Error())
	default:
		log.Printf("internal error: %v", err)
		writeAPIError(w, http.StatusInternalServerError, "internal", "internal server error")
	}
}
