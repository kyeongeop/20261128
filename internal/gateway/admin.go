package gateway

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"local/tlsgateway/internal/inventory"
	"local/tlsgateway/internal/preview"
	"local/tlsgateway/internal/renewal"
)

type renewalRequest struct {
	CertificateID string `json:"certificate_id"`
}

func (s *Service) adminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.handleHealth)
	mux.HandleFunc("/api/certificates", s.handleCertificates)
	mux.HandleFunc("/api/clients", s.handleClients)
	mux.HandleFunc("/api/renewals/next", s.handleNext)
	mux.HandleFunc("/api/renewals/preview", s.handlePreview)
	mux.HandleFunc("/api/renewals/apply", s.handleApply)
	mux.HandleFunc("/api/renewals/previews/", s.handleStoredPreview)
	return mux
}

func (s *Service) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	s.certsMu.RLock()
	count := len(s.certs)
	s.certsMu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":       "ok",
		"certificates": count,
	})
}

func (s *Service) handleCertificates(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	writeJSON(w, http.StatusOK, inventory.Snapshot(s.cfg, time.Now()))
}

func (s *Service) handleClients(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	writeJSON(w, http.StatusOK, s.cfg.Clients)
}

func (s *Service) handleNext(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	entry, err := inventory.NextRenewal(s.cfg, time.Now())
	if err != nil {
		if errors.Is(err, inventory.ErrNoRenewalDue) {
			writeError(w, http.StatusNotFound, err)
			return
		}
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"certificate_id": entry.Config.ID,
		"not_after":      entry.Chain.Leaf.NotAfter.UTC(),
		"renew_before":   entry.Config.RenewBefore,
		"dns_names":      entry.Chain.Leaf.DNSNames,
	})
}

func (s *Service) handlePreview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	req, err := decodeRenewalRequest(w, r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	result, err := s.Preview(r.Context(), req.CertificateID)
	if err != nil {
		if errors.Is(err, inventory.ErrNoRenewalDue) {
			writeError(w, http.StatusNotFound, err)
			return
		}
		writeError(w, http.StatusBadRequest, err)
		return
	}
	w.Header().Set("X-Preview-Result-ID", result.ResultID)
	status := http.StatusOK
	if !result.Passed {
		status = http.StatusUnprocessableEntity
	}
	writeJSON(w, status, result)
}

func (s *Service) handleApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	req, err := decodeRenewalRequest(w, r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	result, err := s.Renew(r.Context(), req.CertificateID)
	if err != nil {
		writeError(w, renewalErrorStatus(err), err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Service) handleStoredPreview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/renewals/previews/")
	id = strings.Trim(id, "/")
	if id == "" || strings.Contains(id, "/") {
		writeError(w, http.StatusBadRequest, errors.New("invalid certificate id"))
		return
	}
	if _, err := s.cfg.CertificateByID(id); err != nil {
		writeError(w, http.StatusNotFound, err)
		return
	}
	result, err := preview.LoadResult(s.cfg, id)
	if err != nil {
		writeError(w, http.StatusNotFound, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func decodeRenewalRequest(w http.ResponseWriter, r *http.Request) (renewalRequest, error) {
	var req renewalRequest
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		return req, err
	}
	return req, nil
}

func renewalErrorStatus(err error) int {
	switch {
	case errors.Is(err, renewal.ErrPreviewRequired),
		errors.Is(err, renewal.ErrPreviewStale),
		errors.Is(err, renewal.ErrNotDue):
		return http.StatusConflict
	case errors.Is(err, inventory.ErrNoRenewalDue):
		return http.StatusNotFound
	default:
		return http.StatusInternalServerError
	}
}

func writeError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]string{"error": err.Error()})
}

func methodNotAllowed(w http.ResponseWriter, allowed string) {
	w.Header().Set("Allow", allowed)
	writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
}

func requireLoopback(address, field string) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	if host == "localhost" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return errors.New("config: " + field + " must bind to a loopback address")
	}
	return nil
}
