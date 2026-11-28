package slo

import (
	"encoding/json"
	"errors"
	"net/http"
)

type logoutHTTPRequest struct {
	SessionID string `json:"session_id"`
}

func NewServer(mgr *Manager) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("POST /slo/logout", func(w http.ResponseWriter, r *http.Request) {
		var req logoutHTTPRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.SessionID == "" {
			writeError(w, http.StatusBadRequest, "session_id is required")
			return
		}
		status, err := mgr.InitiateLogout(req.SessionID)
		if err != nil {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSON(w, http.StatusAccepted, status)
	})

	mux.HandleFunc("GET /slo/events/{eventID}", func(w http.ResponseWriter, r *http.Request) {
		status, err := mgr.EventStatus(r.PathValue("eventID"))
		if err != nil {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, status)
	})

	mux.HandleFunc("GET /slo/apps/{appID}/events", func(w http.ResponseWriter, r *http.Request) {
		events, err := mgr.PullEvents(r.PathValue("appID"))
		if err != nil {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"events": events})
	})

	mux.HandleFunc("POST /slo/apps/{appID}/events/{eventID}/ack", func(w http.ResponseWriter, r *http.Request) {
		delivery, err := mgr.Ack(r.PathValue("appID"), r.PathValue("eventID"), ChannelPull)
		if err != nil {
			if errors.Is(err, ErrEventNotFound) {
				writeError(w, http.StatusNotFound, err.Error())
				return
			}
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, delivery)
	})

	return mux
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
