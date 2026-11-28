package httpapi

import (
	"errors"
	"io"
	"net/http"
)

func (s *Server) listPackages(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"packages": s.svc.ListPackages()})
}

func (s *Server) getPackage(w http.ResponseWriter, r *http.Request) {
	pkg, err := s.svc.GetPackage(r.PathValue("name"), r.PathValue("version"))
	if err != nil {
		mapServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, pkg)
}

func (s *Server) uploadPackage(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	if !requireRole(p, RoleMaintainer, RoleAdmin) {
		writeError(w, http.StatusForbidden, "maintainer or admin role required")
		return
	}
	body := http.MaxBytesReader(w, r.Body, 1<<30)
	pkg, sha, err := s.svc.Upload(
		r.PathValue("name"), r.PathValue("version"), p.User, body)
	if err != nil {
		if errors.Is(err, io.EOF) {
			err = errors.New("empty upload body")
		}
		mapServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"package": pkg,
		"sha256":  sha,
	})
}

func (s *Server) downloadPackage(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	f, pkg, err := s.svc.Download(
		r.PathValue("name"), r.PathValue("version"), p.User)
	if err != nil {
		mapServiceError(w, err)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/x-tar")
	w.Header().Set("X-Package-SHA256", pkg.SHA256)
	w.Header().Set("X-Package-Status", string(pkg.Status))
	w.Header().Set("Content-Disposition",
		`attachment; filename="`+pkg.Name+"-"+pkg.Version+`.tar"`)
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, f)
}

func (s *Server) packageImpact(w http.ResponseWriter, r *http.Request) {
	imp, err := s.svc.ImpactFor(r.PathValue("name"), r.PathValue("version"))
	if err != nil {
		mapServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, imp)
}
