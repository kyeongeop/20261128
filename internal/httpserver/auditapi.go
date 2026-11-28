package httpserver

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"pkgsrv/internal/audit"
)

const (
	defaultLimit = 100
	maxLimit     = 1000
)

// handleAuditSearch supports combined filters, for example:
// /api/audit/events?package=widget&version=1.2.3&user=alice
// &action=upload&action=sign&client=cli/2.0&requestId=req-abc
func (s *Server) handleAuditSearch(w http.ResponseWriter, r *http.Request) {
	filter, err := parseFilter(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_filter", err.Error())
		return
	}
	limit, cursor, err := parsePaging(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_paging", err.Error())
		return
	}

	events, nextCursor, hasMore := s.audit.Search(filter, cursor, limit)
	writeJSON(w, http.StatusOK, map[string]any{
		"events":     events,
		"count":      len(events),
		"nextCursor": nextCursor,
		"hasMore":    hasMore,
	})
}

// handleReleaseExpand returns the full upload/sign/quarantine/download chain
// of one release in sequence order.
func (s *Server) handleReleaseExpand(w http.ResponseWriter, r *http.Request) {
	releaseID := r.PathValue("releaseId")
	events, err := s.audit.ExpandRelease(releaseID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_release", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"releaseId": releaseID,
		"count":     len(events),
		"events":    events,
	})
}

// handleExport streams every event matching the same combined filters.
// format=ndjson (default) or format=tar; original order and redaction hold.
func (s *Server) handleExport(w http.ResponseWriter, r *http.Request) {
	filter, err := parseFilter(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_filter", err.Error())
		return
	}
	events := s.audit.All(filter)
	now := time.Now().UTC()

	switch r.URL.Query().Get("format") {
	case "", "ndjson":
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.Header().Set("Content-Disposition",
			`attachment; filename="audit-export.ndjson"`)
		if err := audit.WriteNDJSON(w, events); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	case "tar":
		w.Header().Set("Content-Type", "application/x-tar")
		w.Header().Set("Content-Disposition",
			`attachment; filename="audit-export.tar"`)
		if err := audit.ExportTar(w, events, now); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	default:
		writeError(w, http.StatusBadRequest, "invalid_format",
			"format must be ndjson or tar")
	}
}

func parseFilter(r *http.Request) (audit.Filter, error) {
	query := r.URL.Query()
	filter := audit.Filter{
		Packages:  normalized(query["package"]),
		Versions:  normalized(query["version"]),
		Users:     normalized(query["user"]),
		Actions:   normalized(query["action"]),
		Clients:   normalized(query["client"]),
		RequestID: strings.TrimSpace(query.Get("requestId")),
		ReleaseID: strings.TrimSpace(query.Get("releaseId")),
	}

	for _, action := range filter.Actions {
		if !knownAction(action) {
			return filter, fmt.Errorf("unknown action %q", action)
		}
	}

	if raw := query.Get("from"); raw != "" {
		from, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return filter, fmt.Errorf("invalid from: %w", err)
		}
		filter.From = from
	}
	if raw := query.Get("to"); raw != "" {
		to, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return filter, fmt.Errorf("invalid to: %w", err)
		}
		filter.To = to
	}
	return filter, nil
}

func parsePaging(r *http.Request) (limit int, cursor int64, err error) {
	limit = defaultLimit
	if raw := r.URL.Query().Get("limit"); raw != "" {
		limit, err = strconv.Atoi(raw)
		if err != nil || limit <= 0 {
			return 0, 0, errors.New("limit must be a positive integer")
		}
		if limit > maxLimit {
			limit = maxLimit
		}
	}
	if raw := r.URL.Query().Get("cursor"); raw != "" {
		cursor, err = strconv.ParseInt(raw, 10, 64)
		if err != nil || cursor < 0 {
			return 0, 0, errors.New("cursor must be a non-negative integer")
		}
	}
	return limit, cursor, nil
}

func normalized(values []string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func knownAction(action string) bool {
	switch action {
	case audit.ActionUpload, audit.ActionSign, audit.ActionQuarantine,
		audit.ActionUnquarantine, audit.ActionPublish, audit.ActionDownload:
		return true
	default:
		return false
	}
}
