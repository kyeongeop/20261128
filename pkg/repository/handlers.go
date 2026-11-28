package repository

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const maxIssueBody = 1 << 20

type issueRequest struct {
	Purpose          string `json:"purpose"`
	ExpiresInSeconds int64  `json:"expires_in_seconds"`
	ExpiresAt        string `json:"expires_at"`
	MaxUses          int    `json:"max_uses"`
	Mode             string `json:"mode"`
}

type credentialResponse struct {
	ID            string     `json:"id"`
	Token         string     `json:"token,omitempty"`
	Package       string     `json:"package"`
	Version       string     `json:"version"`
	Purpose       string     `json:"purpose"`
	Mode          string     `json:"mode"`
	ExpiresAt     time.Time  `json:"expires_at"`
	MaxUses       int        `json:"max_uses"`
	Used          int        `json:"used"`
	RemainingUses int        `json:"remaining_uses"`
	CreatedAt     time.Time  `json:"created_at"`
	RevokedAt     *time.Time `json:"revoked_at,omitempty"`
	DownloadURL   string     `json:"download_url,omitempty"`
}

func credentialMode(maxUses int) string {
	if maxUses == 1 {
		return "one_time"
	}
	return "limited"
}

func credentialResponseFor(info CredentialInfo, token string) credentialResponse {
	out := credentialResponse{
		ID:            info.ID,
		Token:         token,
		Package:       info.Package,
		Version:       info.Version,
		Purpose:       info.Purpose,
		Mode:          credentialMode(info.MaxUses),
		ExpiresAt:     info.ExpiresAt,
		MaxUses:       info.MaxUses,
		Used:          info.Used,
		RemainingUses: info.RemainingUses,
		CreatedAt:     info.CreatedAt,
	}
	if info.RevokedAt != nil {
		out.RevokedAt = info.RevokedAt
	}
	if token != "" {
		out.DownloadURL = "/api/v1/download/" + url.PathEscape(token)
	}
	return out
}

func (s *Server) handleIssueCredential(w http.ResponseWriter, r *http.Request) {
	if status, message := s.authorizedAdmin(r); status != 0 {
		w.Header().Set("WWW-Authenticate", `Bearer realm="package-repository-admin"`)
		code := "admin_unauthorized"
		if status == http.StatusServiceUnavailable {
			code = "admin_not_configured"
		}
		writeError(w, status, code, message)
		return
	}

	name, version := r.PathValue("name"), r.PathValue("version")
	if invalidPathValue(name) || invalidPathValue(version) {
		writeError(w, http.StatusBadRequest, "invalid_request", "package and version path values are required")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxIssueBody)
	var req issueRequest
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "request body must be valid JSON")
		return
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		writeError(w, http.StatusBadRequest, "invalid_json", "request body must contain one JSON object")
		return
	}

	expiresAt, err := s.issueExpiry(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	maxUses, err := issueMaxUses(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	issued, err := s.repo.IssueCredential(IssueParams{
		Package:   name,
		Version:   version,
		Purpose:   req.Purpose,
		ExpiresAt: expiresAt,
		MaxUses:   maxUses,
	})
	if err != nil {
		s.writeRepositoryError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, credentialResponseFor(issued.Credential, issued.Token))
}

func (s *Server) issueExpiry(req issueRequest) (time.Time, error) {
	if req.ExpiresInSeconds > 0 && req.ExpiresAt != "" {
		return time.Time{}, errors.New("set only one of expires_in_seconds or expires_at")
	}
	if req.ExpiresInSeconds > 0 {
		if req.ExpiresInSeconds > 315360000 {
			return time.Time{}, errors.New("expires_in_seconds is too large")
		}
		return s.repo.Now().Add(time.Duration(req.ExpiresInSeconds) * time.Second), nil
	}
	if req.ExpiresAt == "" {
		return time.Time{}, errors.New("expires_in_seconds or expires_at is required")
	}
	parsed, err := time.Parse(time.RFC3339Nano, req.ExpiresAt)
	if err != nil {
		return time.Time{}, errors.New("expires_at must be an RFC3339 timestamp")
	}
	return parsed.UTC(), nil
}

func issueMaxUses(req issueRequest) (int, error) {
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	switch mode {
	case "":
		if req.MaxUses == 0 {
			return 0, errors.New("max_uses is required")
		}
		return req.MaxUses, nil
	case "one_time", "once", "single":
		if req.MaxUses > 1 || req.MaxUses < 0 {
			return 0, errors.New("one_time mode cannot have max_uses greater than 1")
		}
		return 1, nil
	case "limited":
		if req.MaxUses < 1 {
			return 0, errors.New("limited mode requires a positive max_uses")
		}
		return req.MaxUses, nil
	default:
		return 0, errors.New("mode must be one_time or limited")
	}
}

func (s *Server) handleGetCredential(w http.ResponseWriter, r *http.Request) {
	if status, message := s.authorizedAdmin(r); status != 0 {
		w.Header().Set("WWW-Authenticate", `Bearer realm="package-repository-admin"`)
		writeError(w, status, "admin_unauthorized", message)
		return
	}
	info, err := s.repo.GetCredential(r.PathValue("id"))
	if err != nil {
		s.writeRepositoryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, credentialResponseFor(info, ""))
}

func (s *Server) handleRevokeCredential(w http.ResponseWriter, r *http.Request) {
	if status, message := s.authorizedAdmin(r); status != 0 {
		w.Header().Set("WWW-Authenticate", `Bearer realm="package-repository-admin"`)
		writeError(w, status, "admin_unauthorized", message)
		return
	}
	info, err := s.repo.RevokeCredential(r.PathValue("id"))
	if err != nil {
		s.writeRepositoryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, credentialResponseFor(info, ""))
}

func (s *Server) handleTokenDownload(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	if token == "" {
		token = credentialFromRequest(r)
	}
	s.download(w, r, token, r.URL.Query().Get("package"), r.URL.Query().Get("version"))
}

func (s *Server) handleBoundDownload(w http.ResponseWriter, r *http.Request) {
	token := credentialFromRequest(r)
	s.download(w, r, token, r.PathValue("name"), r.PathValue("version"))
}

func credentialFromRequest(r *http.Request) string {
	if token := r.Header.Get("X-Download-Credential"); token != "" {
		return strings.TrimSpace(token)
	}
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
	}
	if token := r.URL.Query().Get("credential"); token != "" {
		return strings.TrimSpace(token)
	}
	return strings.TrimSpace(r.URL.Query().Get("token"))
}

func requestedPurpose(r *http.Request) string {
	if purpose := r.URL.Query().Get("purpose"); purpose != "" {
		return purpose
	}
	return strings.TrimSpace(r.Header.Get("X-Download-Purpose"))
}

func (s *Server) download(w http.ResponseWriter, r *http.Request, token, name, version string) {
	if token == "" {
		w.Header().Set("WWW-Authenticate", `Bearer realm="package-download"`)
		writeError(w, http.StatusUnauthorized, "missing_credential", "a download credential is required")
		return
	}
	grant, err := s.repo.AcquireDownload(token, name, version, requestedPurpose(r))
	if err != nil {
		if errors.Is(err, ErrInvalidCredential) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="package-download"`)
		}
		s.writeRepositoryError(w, err)
		return
	}
	archiveBytes, digest, err := BuildArchive(grant.Version)
	if err != nil {
		s.writeRepositoryError(w, err)
		return
	}

	filename := downloadFilename(grant.Version.Package, grant.Version.Version)
	w.Header().Set("Content-Type", "application/x-tar")
	w.Header().Set("Content-Length", strconv.Itoa(len(archiveBytes)))
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.Header().Set("Cache-Control", "no-store, private")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Package-Name", sanitizeHeaderValue(grant.Version.Package))
	w.Header().Set("X-Package-Version", sanitizeHeaderValue(grant.Version.Version))
	w.Header().Set("X-Package-SHA256", hex.EncodeToString(digest[:]))
	w.Header().Set("Digest", "sha-256="+base64.StdEncoding.EncodeToString(digest[:]))
	w.Header().Set("X-Credential-ID", grant.Credential.ID)
	w.Header().Set("X-Credential-Remaining", strconv.Itoa(grant.Credential.RemainingUses))
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, bytes.NewReader(archiveBytes))
}

func downloadFilename(name, version string) string {
	return sanitizeFilename(name) + "-" + sanitizeFilename(version) + ".tar"
}

func sanitizeFilename(value string) string {
	value = strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, value)
	if value == "" {
		return "package"
	}
	return value
}

func sanitizeHeaderValue(value string) string {
	return strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == 0 {
			return -1
		}
		return r
	}, value)
}
