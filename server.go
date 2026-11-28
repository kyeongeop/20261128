package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	defaultTTL        = 5 * time.Minute
	maxTTL            = 24 * time.Hour
	maxThumbnailCount = 64
)

// Server wires the signer, the one-time token store and the shared file
// directory into an http.Handler using only the standard library.
type Server struct {
	signer *Signer
	store  *FileStore
	files  string
	now    func() time.Time
}

func NewServer(signer *Signer, store *FileStore, files string) *Server {
	return &Server{
		signer: signer,
		store:  store,
		files:  filepath.Clean(files),
		now:    time.Now,
	}
}

func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("POST /tokens", s.handleIssue)
	mux.HandleFunc("GET /preview", s.handlePreview)
	mux.HandleFunc("GET /thumbnail", s.handleThumbnail)
	mux.HandleFunc("GET /page", s.handlePage)
	return mux
}

type issueRequest struct {
	FileName string  `json:"file_name"`
	Version  int     `json:"version"`
	User     string  `json:"user"`
	Purpose  Purpose `json:"purpose"`
	TTL      string  `json:"ttl,omitempty"`
}

type tokenResponse struct {
	Token     string  `json:"token"`
	ID        string  `json:"token_id"`
	FileName  string  `json:"file_name"`
	Version   int     `json:"version"`
	User      string  `json:"user"`
	Purpose   Purpose `json:"purpose"`
	ExpiresAt string  `json:"expires_at"`
}

func (s *Server) mint(req issueRequest) (tokenResponse, error) {
	if req.FileName == "" || req.User == "" || req.Version <= 0 {
		return tokenResponse{}, errors.New("file_name, user and positive version are required")
	}
	switch req.Purpose {
	case PurposePreview, PurposeThumbnail:
	default:
		return tokenResponse{}, errors.New("purpose must be \"preview\" or \"thumbnail\"")
	}
	ttl := defaultTTL
	if req.TTL != "" {
		parsed, err := time.ParseDuration(req.TTL)
		if err != nil {
			return tokenResponse{}, fmt.Errorf("invalid ttl: %w", err)
		}
		if parsed < time.Second || parsed > maxTTL {
			return tokenResponse{}, errors.New("ttl must be between 1s and 24h")
		}
		ttl = parsed
	}
	id, err := newTokenID()
	if err != nil {
		return tokenResponse{}, err
	}
	now := s.now()
	claims := Claims{
		ID:        id,
		FileName:  req.FileName,
		Version:   req.Version,
		User:      req.User,
		Purpose:   req.Purpose,
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(ttl).Unix(),
	}
	token, err := s.signer.Encode(claims)
	if err != nil {
		return tokenResponse{}, err
	}
	if err := s.store.Issue(claims); err != nil {
		return tokenResponse{}, err
	}
	return tokenResponse{
		Token:     token,
		ID:        id,
		FileName:  claims.FileName,
		Version:   claims.Version,
		User:      claims.User,
		Purpose:   claims.Purpose,
		ExpiresAt: time.Unix(claims.ExpiresAt, 0).UTC().Format(time.RFC3339),
	}, nil
}

func (s *Server) handleIssue(w http.ResponseWriter, r *http.Request) {
	var req issueRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}
	resp, err := s.mint(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, resp)
}

// resolveFile makes sure a token can never escape the shared file directory,
// including via ".." segments or absolute paths.
func (s *Server) resolveFile(name string) (string, error) {
	clean := filepath.Clean("/" + name)
	full := filepath.Join(s.files, clean)
	rel, err := filepath.Rel(s.files, full)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errors.New("file path is outside the shared directory")
	}
	return full, nil
}

func (s *Server) handlePreview(w http.ResponseWriter, r *http.Request) {
	claims, ok := s.authorize(w, r, PurposePreview)
	if !ok {
		return
	}
	full, err := s.resolveFile(claims.FileName)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	f, err := os.Open(full)
	if err != nil {
		writeError(w, http.StatusNotFound, "file not found: "+claims.FileName)
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.IsDir() {
		writeError(w, http.StatusNotFound, "file not found: "+claims.FileName)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Preview-User", claims.User)
	w.Header().Set("X-Preview-Version", strconv.Itoa(claims.Version))
	http.ServeContent(w, r, claims.FileName, info.ModTime(), f)
}

func (s *Server) handleThumbnail(w http.ResponseWriter, r *http.Request) {
	claims, ok := s.authorize(w, r, PurposeThumbnail)
	if !ok {
		return
	}
	index := r.URL.Query().Get("index")
	body := fmt.Sprintf("thumbnail for %s v%d (index=%s) issued to %s\n",
		claims.FileName, claims.Version, index, claims.User)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Preview-User", claims.User)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(body))
}

type pageResponse struct {
	FileName   string          `json:"file_name"`
	Version    int             `json:"version"`
	User       string          `json:"user"`
	Preview    tokenResponse   `json:"preview"`
	Thumbnails []tokenResponse `json:"thumbnails"`
}

func (s *Server) handlePage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	count := 8
	if raw := q.Get("thumbnails"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > maxThumbnailCount {
			writeError(w, http.StatusBadRequest, "thumbnails must be between 1 and 64")
			return
		}
		count = parsed
	}
	base := issueRequest{
		FileName: q.Get("file"),
		Version:  parseIntDefault(q.Get("version"), 0),
		User:     q.Get("user"),
		TTL:      q.Get("ttl"),
	}
	previewReq := base
	previewReq.Purpose = PurposePreview
	preview, err := s.mint(previewReq)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	resp := pageResponse{
		FileName:   base.FileName,
		Version:    base.Version,
		User:       base.User,
		Preview:    preview,
		Thumbnails: make([]tokenResponse, 0, count),
	}
	// Each thumbnail receives its own jti and its own token, so redeeming
	// thumbnail #3 does not consume or invalidate thumbnail #4.
	for i := 0; i < count; i++ {
		thumbReq := base
		thumbReq.Purpose = PurposeThumbnail
		tok, err := s.mint(thumbReq)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		resp.Thumbnails = append(resp.Thumbnails, tok)
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) authorize(w http.ResponseWriter, r *http.Request, purpose Purpose) (Claims, bool) {
	token := r.URL.Query().Get("token")
	if token == "" {
		writeError(w, http.StatusUnauthorized, "missing token query parameter")
		return Claims{}, false
	}
	claims, err := s.signer.Decode(token)
	if err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return Claims{}, false
	}
	// Redeem first so that any rejected presentation still burns the token.
	// The store atomically rejects unknown, replayed and expired tokens.
	if _, err := s.store.Redeem(claims); err != nil {
		s.writeClaimError(w, err)
		return Claims{}, false
	}
	if err := claims.ValidAt(s.now(), purpose); err != nil {
		s.writeClaimError(w, err)
		return Claims{}, false
	}
	return claims, true
}

func (s *Server) writeClaimError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrExpiredToken), errors.Is(err, ErrTokenReplayed),
		errors.Is(err, ErrTokenNotFound), errors.Is(err, ErrInvalidToken):
		writeError(w, http.StatusUnauthorized, err.Error())
	case errors.Is(err, ErrPurposeMismatch):
		writeError(w, http.StatusForbidden, err.Error())
	default:
		writeError(w, http.StatusBadRequest, err.Error())
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func parseIntDefault(raw string, fallback int) int {
	if raw == "" {
		return fallback
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return fallback
	}
	return v
}

type errorBody struct {
	Error string `json:"error"`
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, errorBody{Error: msg})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
