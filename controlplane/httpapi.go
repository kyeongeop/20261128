package controlplane

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// NewHandler returns the control-plane JSON API. A commander is required for
// rolling back via /v1/rollouts/{id}/rollback; without one the control plane
// records the per-node plan and waits for external activation.
func NewHandler(cp *ControlPlane, commander Commander) http.Handler {
	if cp == nil {
		panic("controlplane.NewHandler: nil control plane")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		apiJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("POST /v1/nodes", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			ID       string `json:"id"`
			AdminURL string `json:"admin_url"`
		}
		if err := apiDecode(w, r, &body); err != nil {
			apiError(w, http.StatusBadRequest, err)
			return
		}
		member, err := cp.Register(Member{ID: body.ID, AdminURL: body.AdminURL})
		if err != nil {
			apiError(w, http.StatusBadRequest, err)
			return
		}
		apiJSON(w, http.StatusCreated, member)
	})
	mux.HandleFunc("GET /v1/nodes", func(w http.ResponseWriter, _ *http.Request) {
		apiJSON(w, http.StatusOK, map[string]any{"nodes": cp.Members()})
	})
	mux.HandleFunc("POST /v1/nodes/{id}/reports", func(w http.ResponseWriter, r *http.Request) {
		var report Report
		if err := apiDecode(w, r, &report); err != nil {
			apiError(w, http.StatusBadRequest, err)
			return
		}
		report.NodeID = r.PathValue("id")
		if err := cp.Report(report); err != nil {
			apiError(w, http.StatusBadRequest, err)
			return
		}
		apiJSON(w, http.StatusAccepted, map[string]string{"status": "accepted"})
	})
	mux.HandleFunc("GET /v1/inventory", func(w http.ResponseWriter, _ *http.Request) {
		apiJSON(w, http.StatusOK, cp.Inventory())
	})
	mux.HandleFunc("POST /v1/rollouts", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			TargetVersion string `json:"target_version"`
		}
		if err := apiDecode(w, r, &body); err != nil {
			apiError(w, http.StatusBadRequest, err)
			return
		}
		rollout, err := cp.BeginRollout(body.TargetVersion)
		if err != nil {
			status := http.StatusConflict
			if errors.Is(err, ErrRolloutActive) {
				status = http.StatusConflict
			}
			apiError(w, status, err)
			return
		}
		apiJSON(w, http.StatusCreated, rollout)
	})
	mux.HandleFunc("GET /v1/rollouts", func(w http.ResponseWriter, _ *http.Request) {
		apiJSON(w, http.StatusOK, map[string]any{"rollouts": cp.Rollouts()})
	})
	mux.HandleFunc("GET /v1/rollouts/{id}", func(w http.ResponseWriter, r *http.Request) {
		rollout, err := cp.Rollout(r.PathValue("id"))
		if err != nil {
			apiError(w, http.StatusNotFound, err)
			return
		}
		apiJSON(w, http.StatusOK, rollout)
	})
	mux.HandleFunc("POST /v1/rollouts/{id}/rollback", func(w http.ResponseWriter, r *http.Request) {
		rollout, err := cp.Rollback(r.Context(), r.PathValue("id"), commander)
		if err != nil {
			status := http.StatusConflict
			if errors.Is(err, ErrUnknownRollout) {
				status = http.StatusNotFound
			}
			apiError(w, status, err)
			return
		}
		apiJSON(w, http.StatusOK, rollout)
	})
	return mux
}

// HTTPCommander activates an archived version on a node over its local API.
type HTTPCommander struct {
	Client *http.Client
}

// ActivateCertificate implements Commander.
func (c *HTTPCommander) ActivateCertificate(ctx context.Context, member Member, version string) error {
	if strings.TrimSpace(member.AdminURL) == "" {
		return fmt.Errorf("node %s has no administration URL", member.ID)
	}
	payload, err := json.Marshal(map[string]string{"version": version})
	if err != nil {
		return err
	}
	endpoint := strings.TrimRight(member.AdminURL, "/") + "/v1/activate"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	client := c.Client
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil
	}
	var body struct {
		Error string `json:"error"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body)
	if body.Error == "" {
		body.Error = resp.Status
	}
	return fmt.Errorf("node %s: %s", member.ID, body.Error)
}

func apiDecode(w http.ResponseWriter, r *http.Request, target any) error {
	defer r.Body.Close()
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return fmt.Errorf("decode request: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return errors.New("request body must contain exactly one JSON object")
	}
	return nil
}

func apiJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func apiError(w http.ResponseWriter, status int, err error) {
	apiJSON(w, status, map[string]string{"error": err.Error()})
}
