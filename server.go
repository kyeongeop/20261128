package main

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"
)

//go:embed web/*
var webAssets embed.FS

// Server exposes the admin batch-revoke workflow and public share links.
type Server struct {
	store *Store
	mux   *http.ServeMux
	index []byte
}

func NewServer(store *Store) *Server {
	index, _ := webAssets.ReadFile("web/index.html")
	s := &Server{store: store, mux: http.NewServeMux(), index: index}
	s.mux.HandleFunc("GET /{$}", s.handleIndex)
	assets, _ := fs.Sub(webAssets, "web")
	s.mux.Handle("GET /assets/", http.StripPrefix("/assets", http.FileServer(http.FS(assets))))

	s.mux.HandleFunc("POST /api/files", s.handleUpload)
	s.mux.HandleFunc("GET /api/files", s.handleListFiles)
	s.mux.HandleFunc("POST /api/shares", s.handleCreateShare)
	s.mux.HandleFunc("GET /api/shares", s.handleListShares)
	s.mux.HandleFunc("POST /api/shares/{id}/revoke", s.handleRevokeShare)

	s.mux.HandleFunc("POST /api/shares/batch/preview", s.handleBatchPreview)
	s.mux.HandleFunc("POST /api/shares/revoke/preview", s.handleBatchPreview)
	s.mux.HandleFunc("POST /api/shares/batch-revoke/preview", s.handleBatchPreview)
	s.mux.HandleFunc("POST /api/shares/batch/revoke", s.handleBatchRevoke)
	s.mux.HandleFunc("POST /api/shares/batch-revoke", s.handleBatchRevoke)
	s.mux.HandleFunc("POST /api/shares/revoke", s.handleBatchRevoke)

	s.mux.HandleFunc("GET /api/audits", s.handleAudits)
	s.mux.HandleFunc("GET /api/audit", s.handleAudits)
	s.mux.HandleFunc("GET /api/healthz", s.handleHealth)
	s.mux.HandleFunc("GET /s/{id}", s.handlePreview)
	s.mux.HandleFunc("GET /s/{id}/download", s.handleDownload)
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	s.mux.ServeHTTP(w, r)
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self' data:")
	_, _ = w.Write(s.index)
}

type apiErrorDetail struct {
	Code             string `json:"code"`
	Message          string `json:"message"`
	ActualFileCount  *int   `json:"actualFileCount,omitempty"`
	ActualShareCount *int   `json:"actualShareCount,omitempty"`
}

type apiErrorBody struct {
	Error apiErrorDetail `json:"error"`
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, apiErrorBody{Error: apiErrorDetail{Code: code, Message: message}})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(dst); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "请求体不是有效的 JSON")
		return false
	}
	return true
}

func actorOf(r *http.Request) string {
	for _, header := range []string{"X-Admin-User", "X-User"} {
		if value := strings.TrimSpace(r.Header.Get(header)); value != "" {
			return value
		}
	}
	return "admin"
}

func shareOwnerOf(r *http.Request) string {
	if value := strings.TrimSpace(r.Header.Get("X-User")); value != "" {
		return value
	}
	return "anonymous"
}

type filterInput struct {
	Owner         string `json:"owner"`
	Creator       string `json:"creator"`
	Directory     string `json:"directory"`
	Dir           string `json:"dir"`
	CreatedFrom   string `json:"createdFrom"`
	CreatedAfter  string `json:"createdAfter"`
	CreatedTo     string `json:"createdTo"`
	CreatedBefore string `json:"createdBefore"`
	Status        string `json:"status"`
	LinkStatus    string `json:"linkStatus"`
}

func (in filterInput) toFilter() (ShareFilter, error) {
	owner := strings.TrimSpace(in.Owner)
	if owner == "" {
		owner = strings.TrimSpace(in.Creator)
	}
	if len(owner) > 200 {
		return ShareFilter{}, errors.New("负责人名称过长")
	}
	directory := strings.TrimSpace(in.Directory)
	if directory == "" {
		directory = strings.TrimSpace(in.Dir)
	}
	if len(directory) > 500 {
		return ShareFilter{}, errors.New("目录名称过长")
	}
	dir, err := normalizeDirectory(directory)
	if err != nil {
		return ShareFilter{}, err
	}
	if directory == "" {
		dir = ""
	}
	fromRaw := firstNonEmpty(in.CreatedFrom, in.CreatedAfter)
	toRaw := firstNonEmpty(in.CreatedTo, in.CreatedBefore)
	from, err := parseTimeBoundary(fromRaw, false)
	if err != nil {
		return ShareFilter{}, fmt.Errorf("createdFrom: %w", err)
	}
	to, err := parseTimeBoundary(toRaw, true)
	if err != nil {
		return ShareFilter{}, fmt.Errorf("createdTo: %w", err)
	}
	if from != nil && to != nil && from.After(*to) {
		return ShareFilter{}, errors.New("createdFrom 不能晚于 createdTo")
	}
	statusRaw := firstNonEmpty(in.Status, in.LinkStatus)
	status, err := normalizeStatus(statusRaw)
	if err != nil {
		return ShareFilter{}, err
	}
	return ShareFilter{
		Owner: owner, Directory: dir,
		CreatedFrom: from, CreatedTo: to, Status: status,
	}, nil
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func parseTimeBoundary(raw string, endOfDay bool) (*time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	if len(raw) == len("2006-01-02") {
		value, err := time.ParseInLocation("2006-01-02", raw, time.UTC)
		if err != nil {
			return nil, err
		}
		if endOfDay {
			value = value.Add(24*time.Hour - time.Nanosecond)
		}
		return &value, nil
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05",
		"2006-01-02T15:04",
	} {
		value, err := time.ParseInLocation(layout, raw, time.UTC)
		if err == nil {
			value = value.UTC()
			return &value, nil
		}
	}
	return nil, errors.New("时间格式应为 RFC3339 或 YYYY-MM-DD")
}

func filterFromQuery(r *http.Request) (ShareFilter, error) {
	query := r.URL.Query()
	return filterInput{
		Owner:         query.Get("owner"),
		Directory:     query.Get("directory"),
		CreatedFrom:   firstNonEmpty(query.Get("createdFrom"), query.Get("created_from")),
		CreatedAfter:  query.Get("createdAfter"),
		CreatedTo:     firstNonEmpty(query.Get("createdTo"), query.Get("created_to")),
		CreatedBefore: query.Get("createdBefore"),
		Status:        firstNonEmpty(query.Get("status"), query.Get("linkStatus")),
	}.toFilter()
}

func (s *Server) handleUpload(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<20)
	if err := r.ParseMultipartForm(8 << 20); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_multipart", "文件上传格式无效或超过 64 MiB")
		return
	}
	defer r.MultipartForm.RemoveAll()
	file, header, err := r.FormFile("file")
	if err != nil {
		writeError(w, http.StatusBadRequest, "missing_file", "缺少 file 文件字段")
		return
	}
	defer file.Close()
	content, err := io.ReadAll(io.LimitReader(file, 64<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, "read_failed", "读取上传文件失败")
		return
	}
	stored, err := s.store.AddFile(header.Filename, r.FormValue("directory"), content)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "upload_failed", "保存文件失败")
		return
	}
	writeJSON(w, http.StatusCreated, stored)
}

func (s *Server) handleListFiles(w http.ResponseWriter, r *http.Request) {
	files := s.store.Files()
	writeJSON(w, http.StatusOK, map[string]any{"files": files, "fileCount": len(files)})
}

type createShareRequest struct {
	FileID string `json:"fileId"`
	TTL    string `json:"ttl"`
}

type createShareResponse struct {
	ID        string     `json:"id"`
	URL       string     `json:"url"`
	FileID    string     `json:"fileId"`
	Owner     string     `json:"owner"`
	CreatedAt time.Time  `json:"createdAt"`
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`
	Status    string     `json:"status"`
}

func (s *Server) handleCreateShare(w http.ResponseWriter, r *http.Request) {
	var req createShareRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.FileID) == "" {
		writeError(w, http.StatusBadRequest, "missing_file_id", "fileId 不能为空")
		return
	}
	share, err := s.store.CreateShare(req.FileID, shareOwnerOf(r), req.TTL)
	switch {
	case errors.Is(err, ErrInvalidTTL):
		writeError(w, http.StatusBadRequest, "invalid_ttl", err.Error())
	case errors.Is(err, fs.ErrNotExist):
		writeError(w, http.StatusNotFound, "file_not_found", "文件不存在")
	case err != nil:
		writeError(w, http.StatusInternalServerError, "create_failed", "创建分享链接失败")
	default:
		writeJSON(w, http.StatusCreated, createShareResponse{
			ID: share.ID, URL: "/s/" + share.ID, FileID: share.FileID,
			Owner: share.Owner, CreatedAt: share.CreatedAt,
			ExpiresAt: share.ExpiresAt, Status: share.status(s.store.now().UTC()),
		})
	}
}

type shareListResponse struct {
	Shares     []ShareView    `json:"shares"`
	Files      []AffectedFile `json:"files"`
	ShareCount int            `json:"shareCount"`
	FileCount  int            `json:"fileCount"`
	Filter     ShareFilter    `json:"filter"`
}

func (s *Server) handleListShares(w http.ResponseWriter, r *http.Request) {
	filter, err := filterFromQuery(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_filter", err.Error())
		return
	}
	views, files := s.store.ShareViews(filter)
	writeJSON(w, http.StatusOK, shareListResponse{
		Shares: views, Files: files,
		ShareCount: len(views), FileCount: len(files), Filter: filter,
	})
}

type revokeShareRequest struct {
	Reason string `json:"reason"`
}

func (s *Server) handleRevokeShare(w http.ResponseWriter, r *http.Request) {
	req := revokeShareRequest{}
	if r.ContentLength != 0 {
		if !decodeJSON(w, r, &req) {
			return
		}
	}
	err := s.store.RevokeShare(r.PathValue("id"), shareOwnerOf(r), req.Reason)
	switch {
	case errors.Is(err, ErrShareNotFound), errors.Is(err, fs.ErrNotExist):
		writeError(w, http.StatusNotFound, "share_not_found", "分享链接不存在")
	case errors.Is(err, ErrForbidden):
		writeError(w, http.StatusForbidden, "forbidden", err.Error())
	case err != nil:
		writeError(w, http.StatusInternalServerError, "revoke_failed", "撤销分享链接失败")
	default:
		writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
	}
}

type batchRequest struct {
	filterInput
	Filter             *filterInput `json:"filter"`
	Reason             string       `json:"reason"`
	ExpectedFileCount  *int         `json:"expectedFileCount"`
	ExpectedShareCount *int         `json:"expectedShareCount"`
}

func (req batchRequest) toFilter() (ShareFilter, error) {
	input := req.filterInput
	if req.Filter != nil {
		input = *req.Filter
	}
	return input.toFilter()
}

func (s *Server) handleBatchPreview(w http.ResponseWriter, r *http.Request) {
	var req batchRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	filter, err := req.toFilter()
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_filter", err.Error())
		return
	}
	preview, err := s.store.PreviewBatch(filter)
	switch {
	case errors.Is(err, ErrEmptyFilter):
		writeError(w, http.StatusBadRequest, "empty_filter", "至少选择一个筛选条件")
	case err != nil:
		writeError(w, http.StatusInternalServerError, "preview_failed", "生成撤销预览失败")
	default:
		writeJSON(w, http.StatusOK, preview)
	}
}

func (s *Server) handleBatchRevoke(w http.ResponseWriter, r *http.Request) {
	var req batchRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	filter, err := req.toFilter()
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_filter", err.Error())
		return
	}
	if req.ExpectedFileCount != nil && *req.ExpectedFileCount < 0 ||
		req.ExpectedShareCount != nil && *req.ExpectedShareCount < 0 {
		writeError(w, http.StatusBadRequest, "invalid_count", "预期数量不能为负数")
		return
	}
	result, err := s.store.BatchRevoke(
		filter, req.Reason, actorOf(r), req.ExpectedFileCount, req.ExpectedShareCount,
	)
	var mismatch *CountMismatchError
	switch {
	case errors.As(err, &mismatch):
		files, shares := mismatch.ActualFiles, mismatch.ActualShares
		writeJSON(w, http.StatusConflict, apiErrorBody{Error: apiErrorDetail{
			Code: "preview_stale", Message: "影响范围已变化，请重新预览",
			ActualFileCount: &files, ActualShareCount: &shares,
		}})
	case errors.Is(err, ErrEmptyFilter):
		writeError(w, http.StatusBadRequest, "empty_filter", "至少选择一个筛选条件")
	case errors.Is(err, ErrReasonRequired):
		writeError(w, http.StatusBadRequest, "reason_required", "撤销原因不能为空")
	case errors.Is(err, ErrReasonTooLong):
		writeError(w, http.StatusBadRequest, "reason_too_long", "撤销原因不能超过 500 个字符")
	case errors.Is(err, ErrNoMatchingShares):
		writeError(w, http.StatusConflict, "no_matching_shares", "没有可撤销的分享链接")
	case err != nil:
		writeError(w, http.StatusInternalServerError, "revoke_failed", "批量撤销失败，未修改任何链接")
	default:
		writeJSON(w, http.StatusOK, result)
	}
}

func (s *Server) handleAudits(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 || value > 200 {
			writeError(w, http.StatusBadRequest, "invalid_limit", "limit 应为 1 到 200 之间")
			return
		}
		limit = value
	}
	records := s.store.Audits(limit)
	writeJSON(w, http.StatusOK, map[string]any{"records": records, "count": len(records)})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

const expiredPageHTML = `<!DOCTYPE html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>链接已失效</title></head>
<body>
  <main id="share-expired">
    <h1>链接已失效</h1>
    <p>该分享链接已过期或已被管理员撤销。</p>
  </main>
</body>
</html>
`

func writeExpiredPage(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusGone)
	_, _ = io.WriteString(w, expiredPageHTML)
}

func (s *Server) activeShare(w http.ResponseWriter, r *http.Request) (Share, SharedFile, bool) {
	share, ok := s.store.Share(r.PathValue("id"))
	if !ok {
		writeError(w, http.StatusNotFound, "share_not_found", "分享链接不存在")
		return Share{}, SharedFile{}, false
	}
	if share.status(s.store.now().UTC()) != shareStatusActive {
		writeExpiredPage(w)
		return Share{}, SharedFile{}, false
	}
	file, ok := s.store.File(share.FileID)
	if !ok {
		writeError(w, http.StatusNotFound, "file_not_found", "分享文件不存在")
		return Share{}, SharedFile{}, false
	}
	return share, file, true
}

func (s *Server) handlePreview(w http.ResponseWriter, r *http.Request) {
	share, file, ok := s.activeShare(w, r)
	if !ok {
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
	fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>%s</title></head>
<body>
  <main id="share-preview">
    <h1>%s</h1>
    <p>目录：%s</p>
    <p>大小：%d 字节</p>
    <p><a href="/s/%s/download" rel="noreferrer">下载文件</a></p>
  </main>
</body>
</html>
`, html.EscapeString(file.Name), html.EscapeString(file.Name),
		html.EscapeString(file.Directory), file.Size, html.EscapeString(share.ID))
}

func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request) {
	_, file, ok := s.activeShare(w, r)
	if !ok {
		return
	}
	content, err := s.store.FileContent(file.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read_failed", "读取分享文件失败")
		return
	}
	disposition := mime.FormatMediaType("attachment", map[string]string{"filename": file.Name})
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", disposition)
	w.Header().Set("Content-Length", strconv.Itoa(len(content)))
	_, _ = w.Write(content)
}
