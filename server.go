package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"io/fs"
	"net/http"
	"strings"
	"time"
)

// Server 暴露文件上传、分享管理与公开访问接口。
type Server struct {
	store *Store
	mux   *http.ServeMux
}

// NewServer 基于 store 构造 HTTP 服务。
func NewServer(store *Store) *Server {
	s := &Server{store: store, mux: http.NewServeMux()}
	s.mux.HandleFunc("POST /api/files", s.handleUpload)
	s.mux.HandleFunc("GET /api/files", s.handleListFiles)
	s.mux.HandleFunc("POST /api/shares", s.handleCreateShare)
	s.mux.HandleFunc("POST /api/shares/{id}/revoke", s.handleRevokeShare)
	s.mux.HandleFunc("GET /s/{id}", s.handlePreview)
	s.mux.HandleFunc("GET /s/{id}/download", s.handleDownload)
	s.mux.HandleFunc("GET /s/{id}/thumb", s.handleThumb)
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

func userOf(r *http.Request) string {
	if u := strings.TrimSpace(r.Header.Get("X-User")); u != "" {
		return u
	}
	return "anonymous"
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func (s *Server) handleUpload(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeError(w, http.StatusBadRequest, "invalid multipart form")
		return
	}
	f, hdr, err := r.FormFile("file")
	if err != nil {
		writeError(w, http.StatusBadRequest, "missing file field")
		return
	}
	defer f.Close()
	content, err := io.ReadAll(io.LimitReader(f, 64<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, "read file failed")
		return
	}
	stored, err := s.store.AddFile(hdr.Filename, content)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "save file failed")
		return
	}
	writeJSON(w, http.StatusCreated, stored)
}

func (s *Server) handleListFiles(w http.ResponseWriter, r *http.Request) {
	s.store.mu.Lock()
	files := make([]StoredFile, 0, len(s.store.files))
	for _, f := range s.store.files {
		files = append(files, f)
	}
	s.store.mu.Unlock()
	writeJSON(w, http.StatusOK, files)
}

type createShareRequest struct {
	FileID string `json:"fileId"`
	TTL    string `json:"ttl"` // "1h" | "1d" | "7d" | ""（永久）
}

type shareResponse struct {
	ID        string     `json:"id"`
	URL       string     `json:"url"`
	FileID    string     `json:"fileId"`
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`
}

func (s *Server) handleCreateShare(w http.ResponseWriter, r *http.Request) {
	var req createShareRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	sh, err := s.store.CreateShare(req.FileID, userOf(r), req.TTL)
	switch {
	case errors.Is(err, ErrInvalidTTL):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, fs.ErrNotExist):
		writeError(w, http.StatusNotFound, "file not found")
	case err != nil:
		writeError(w, http.StatusInternalServerError, "create share failed")
	default:
		resp := shareResponse{ID: sh.ID, URL: "/s/" + sh.ID, FileID: sh.FileID}
		if !sh.ExpiresAt.IsZero() {
			t := sh.ExpiresAt
			resp.ExpiresAt = &t
		}
		writeJSON(w, http.StatusCreated, resp)
	}
}

func (s *Server) handleRevokeShare(w http.ResponseWriter, r *http.Request) {
	err := s.store.RevokeShare(r.PathValue("id"), userOf(r))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		writeError(w, http.StatusNotFound, "share not found")
	case errors.Is(err, errForbidden):
		writeError(w, http.StatusForbidden, err.Error())
	case err != nil:
		writeError(w, http.StatusInternalServerError, "revoke failed")
	default:
		writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
	}
}

// resolveLiveShare 校验分享链接有效性；失效时写入统一的失效页并返回 nil。
func (s *Server) resolveLiveShare(w http.ResponseWriter, r *http.Request) *Share {
	sh, ok := s.store.Share(r.PathValue("id"))
	if !ok {
		writeError(w, http.StatusNotFound, "share not found")
		return nil
	}
	if !sh.Live(s.store.now()) {
		writeExpiredPage(w)
		return nil
	}
	return &sh
}

// expiredPageHTML 是预览、下载、缩略图三个接口共用的失效页。
const expiredPageHTML = `<!DOCTYPE html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>链接已失效</title></head>
<body>
  <main id="share-expired">
    <h1>链接已失效</h1>
    <p>该分享链接已过期或已被创建者撤销。</p>
  </main>
</body>
</html>
`

func writeExpiredPage(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusGone)
	_, _ = io.WriteString(w, expiredPageHTML)
}

func (s *Server) handlePreview(w http.ResponseWriter, r *http.Request) {
	sh := s.resolveLiveShare(w, r)
	if sh == nil {
		return
	}
	f, ok := s.store.File(sh.FileID)
	if !ok {
		writeError(w, http.StatusNotFound, "file not found")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>预览 %s</title></head>
<body>
  <main id="share-preview">
    <h1>%s</h1>
    <p>大小：%d 字节</p>
    <img src="/s/%s/thumb" alt="缩略图">
    <a href="/s/%s/download">下载</a>
  </main>
</body>
</html>
`, html.EscapeString(f.Name), html.EscapeString(f.Name), f.Size, sh.ID, sh.ID)
}

func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request) {
	sh := s.resolveLiveShare(w, r)
	if sh == nil {
		return
	}
	f, ok := s.store.File(sh.FileID)
	if !ok {
		writeError(w, http.StatusNotFound, "file not found")
		return
	}
	content, err := s.store.FileContent(f.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read file failed")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", f.Name))
	_, _ = w.Write(content)
}

func (s *Server) handleThumb(w http.ResponseWriter, r *http.Request) {
	sh := s.resolveLiveShare(w, r)
	if sh == nil {
		return
	}
	content, err := s.store.ThumbContent(sh.FileID)
	if err != nil {
		writeError(w, http.StatusNotFound, "thumbnail not found")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(content)
}
