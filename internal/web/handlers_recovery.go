package web

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"recovery-console/internal/service"
	"recovery-console/internal/store"
)

// handleConsole is the owner page: batch metadata (generation time,
// remaining count), rotation and download entry points. Plaintext codes are
// never rendered into HTML here.
func (s *Server) handleConsole(w http.ResponseWriter, r *http.Request) {
	sess, _ := sessionFrom(r.Context())
	views, err := s.svc.Metadata(sess.Username)
	data := map[string]any{
		"Session": sess,
		"Batches": views,
		"Notice":  r.URL.Query().Get("notice"),
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.tmpl.render(w, http.StatusOK, "console", data)
}

// handleDownloadPage shows generation time and remaining count and offers a
// single file-download action; no plaintext code is embedded in the page.
func (s *Server) handleDownloadPage(w http.ResponseWriter, r *http.Request) {
	sess, _ := sessionFrom(r.Context())
	_, view, err := s.svc.DownloadCodes(sess.Username)
	if err != nil {
		if errors.Is(err, service.ErrNoActiveBatch) {
			s.tmpl.render(w, http.StatusOK, "download", map[string]any{
				"Session": sess,
				"Empty":   true,
			})
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.tmpl.render(w, http.StatusOK, "download", map[string]any{
		"Session": sess,
		"View":    view,
	})
}

// handleDownloadFile streams the plaintext recovery codes as a text file
// attachment. Only the authenticated owner can reach this handler.
func (s *Server) handleDownloadFile(w http.ResponseWriter, r *http.Request) {
	sess, _ := sessionFrom(r.Context())
	codes, view, err := s.svc.DownloadCodes(sess.Username)
	if err != nil {
		http.Error(w, "no active recovery-code batch", http.StatusNotFound)
		return
	}
	filename := fmt.Sprintf("recovery-codes-%s.txt", sess.Username)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	w.Header().Set("Cache-Control", "no-store")
	writeRecoveryFile(w, sess.Username, codes, view)
}

func (s *Server) handleRotateForm(w http.ResponseWriter, r *http.Request) {
	sess, _ := sessionFrom(r.Context())
	result, err := s.svc.Rotate(sess.Username)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// The browser receives the new plaintext codes exactly once, as a file.
	filename := fmt.Sprintf("recovery-codes-%s.txt", sess.Username)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	w.Header().Set("Cache-Control", "no-store")
	writeRecoveryFile(w, sess.Username, result.Codes, &result.View)
}

// ---- JSON API (owner only) ------------------------------------------------

func (s *Server) handleAPIMetadata(w http.ResponseWriter, r *http.Request) {
	sess, _ := sessionFrom(r.Context())
	views, err := s.svc.Metadata(sess.Username)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "no recovery-code metadata")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"batches": views})
}

func (s *Server) handleAPIRotate(w http.ResponseWriter, r *http.Request) {
	sess, _ := sessionFrom(r.Context())
	result, err := s.svc.Rotate(sess.Username)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"batch":   result.View,
		"codes":   result.Codes,
		"warning": "save these codes now; previous codes are revoked and this response is the only plaintext delivery",
	})
}

func (s *Server) handleAPIDownload(w http.ResponseWriter, r *http.Request) {
	sess, _ := sessionFrom(r.Context())
	codes, view, err := s.svc.DownloadCodes(sess.Username)
	if err != nil {
		if errors.Is(err, service.ErrNoActiveBatch) {
			writeJSONError(w, http.StatusNotFound, "no active recovery-code batch")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"batch":        view,
		"codes":        codes,
		"delivery":     "download only; never rendered into HTML",
		"generated_at": view.CreatedAt.Format(time.RFC3339),
		"remaining":    view.Remaining,
	})
}

func writeRecoveryFile(w http.ResponseWriter, username string, codes []string, view *service.BatchView) {
	var b strings.Builder
	fmt.Fprintf(&b, "Account recovery codes for %s\n", username)
	fmt.Fprintf(&b, "Generated at: %s\n", view.CreatedAt.Format(time.RFC3339))
	fmt.Fprintf(&b, "Batch: %s\n", view.BatchID)
	fmt.Fprintf(&b, "Remaining unused: %d of %d\n", view.Remaining, view.Total)
	b.WriteString("\nEach code works exactly once. Regenerating codes revokes all previous codes.\n\n")
	for i, code := range codes {
		fmt.Fprintf(&b, "%2d. %s\n", i+1, code)
	}
	b.WriteString("\nKeep this file in a safe place. Administrators cannot view these codes.\n")
	fmt.Fprint(w, b.String())
}
