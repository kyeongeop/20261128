package fileshare

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
)

const (
	defaultAdminToken = "change-me"
	auditLimit        = 200
)

// Config 是服务配置。AdminDir 必须位于共享目录之外，
// 这样冻结共享目录不会影响冻结状态与审计日志的写入。
type Config struct {
	SharedDir  string
	AdminDir   string
	AdminToken string
}

// Server 聚合共享目录访问、冻结管理与审计日志。
type Server struct {
	store   *Store
	freeze  *FreezeManager
	audit   *AuditLog
	token   string
	handler http.Handler
}

func NewServer(cfg Config) (*Server, error) {
	if cfg.AdminToken == "" {
		cfg.AdminToken = defaultAdminToken
	}
	freeze, err := LoadFreezeManager(cfg.AdminDir)
	if err != nil {
		return nil, err
	}
	audit, err := OpenAuditLog(cfg.AdminDir)
	if err != nil {
		return nil, err
	}
	store, err := NewStore(cfg.SharedDir, freeze, audit)
	if err != nil {
		audit.Close()
		return nil, err
	}
	server := &Server{
		store:  store,
		freeze: freeze,
		audit:  audit,
		token:  cfg.AdminToken,
	}
	server.handler = server.routes()
	return server, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.handler.ServeHTTP(w, r)
}

func (s *Server) Close() error {
	return s.audit.Close()
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", s.handleHealth)
	mux.HandleFunc("GET /files/{path...}", s.handleReadFile)
	mux.HandleFunc("GET /files", s.handleListRoot)
	mux.HandleFunc("POST /admin/freeze", s.handleFreeze)
	mux.HandleFunc("POST /admin/unfreeze", s.handleUnfreeze)
	mux.HandleFunc("GET /admin/status", s.handleStatus)
	mux.HandleFunc("GET /admin/audit", s.handleAudit)
	return mux
}

// actorFromRequest 从请求头解析访问者；缺省视为匿名访客。
func actorFromRequest(r *http.Request) (Actor, error) {
	actorType := r.Header.Get("X-Actor-Type")
	if actorType == "" {
		actorType = ActorGuest
	}
	switch actorType {
	case ActorUser, ActorGuest, ActorBackground:
	default:
		return Actor{}, ErrInvalidPath
	}
	id := r.Header.Get("X-Actor-Id")
	if id == "" {
		id = "anonymous"
	}
	return Actor{ID: id, Type: actorType}, nil
}

func (s *Server) requireAdmin(r *http.Request) bool {
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	return subtle.ConstantTimeCompare([]byte(token), []byte(s.token)) == 1
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]string{"error": code, "message": message})
}

func statusForError(err error) (int, string) {
	switch {
	case errors.Is(err, ErrDirectoryFrozen):
		return http.StatusLocked, "directory_frozen"
	case errors.Is(err, ErrNotFound):
		return http.StatusNotFound, "not_found"
	case errors.Is(err, ErrInvalidPath):
		return http.StatusBadRequest, "invalid_path"
	case errors.Is(err, ErrReasonRequired):
		return http.StatusBadRequest, "reason_required"
	case errors.Is(err, ErrConfirmRequired):
		return http.StatusBadRequest, "confirmation_required"
	case errors.Is(err, ErrAlreadyFrozen):
		return http.StatusConflict, "already_frozen"
	case errors.Is(err, ErrNotFrozen):
		return http.StatusConflict, "not_frozen"
	default:
		return http.StatusInternalServerError, "internal_error"
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleListRoot(w http.ResponseWriter, r *http.Request) {
	s.serveList(w, r, "/")
}

func (s *Server) handleReadFile(w http.ResponseWriter, r *http.Request) {
	rel := r.PathValue("path")
	if strings.HasSuffix(r.URL.Path, "/") {
		s.serveList(w, r, rel)
		return
	}
	actor, err := actorFromRequest(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_actor", "unknown X-Actor-Type")
		return
	}
	opened, err := s.store.Open(actor, rel)
	if err != nil {
		status, code := statusForError(err)
		writeError(w, status, code, err.Error())
		return
	}
	defer opened.File.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", jsonSize(opened.Size))
	_, _ = io.Copy(w, opened.File)
}

func (s *Server) serveList(w http.ResponseWriter, r *http.Request, rel string) {
	actor, err := actorFromRequest(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_actor", "unknown X-Actor-Type")
		return
	}
	entries, err := s.store.List(actor, rel)
	if err != nil {
		status, code := statusForError(err)
		writeError(w, status, code, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

func jsonSize(size int64) string {
	return strconv.FormatInt(size, 10)
}
