// Package nodeagent exposes one gateway node's certificate inventory and
// activation API, and reports snapshots to the control plane.
package nodeagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/kyeongeop/20261128/certver"
	"github.com/kyeongeop/20261128/controlplane"
)

// Agent reports a single node's active certificate.
type Agent struct {
	ID              string
	ControlPlaneURL string
	// HeartbeatInterval controls automatic reports after Start. Zero uses 10s.
	HeartbeatInterval time.Duration

	manager *certver.Manager
	client  *http.Client
	now     func() time.Time

	mu       sync.Mutex
	adminURL string
	server   *http.Server
	listener net.Listener
	cancel   context.CancelFunc
}

// New creates a node agent. ControlPlaneURL may be empty for offline use.
func New(id string, manager *certver.Manager) (*Agent, error) {
	if strings.TrimSpace(id) == "" {
		return nil, errors.New("node ID is required")
	}
	if manager == nil {
		return nil, errors.New("certificate manager is required")
	}
	return &Agent{
		ID:      id,
		manager: manager,
		client:  &http.Client{Timeout: 5 * time.Second},
		now:     time.Now,
	}, nil
}

// SetAdminURL records the externally reachable node API address.
func (a *Agent) SetAdminURL(adminURL string) {
	a.mu.Lock()
	a.adminURL = strings.TrimRight(strings.TrimSpace(adminURL), "/")
	a.mu.Unlock()
}

// AdminURL returns the node API address used by rollback commands.
func (a *Agent) AdminURL() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.adminURL
}

// Start opens the node administration listener and serves it until Shutdown.
func (a *Agent) Start(addr string) (string, error) {
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return "", fmt.Errorf("listen node API on %s: %w", addr, err)
	}
	a.mu.Lock()
	if a.listener != nil {
		a.mu.Unlock()
		_ = listener.Close()
		return "", errors.New("node agent is already started")
	}
	a.listener = listener
	if a.adminURL == "" {
		a.adminURL = "http://" + listener.Addr().String()
	}
	a.server = &http.Server{
		Handler:           a.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	server := a.server
	if strings.TrimSpace(a.ControlPlaneURL) != "" {
		ctx, cancel := context.WithCancel(context.Background())
		a.cancel = cancel
		interval := a.HeartbeatInterval
		if interval <= 0 {
			interval = 10 * time.Second
		}
		go a.heartbeat(ctx, interval)
	}
	adminURL := a.adminURL
	a.mu.Unlock()

	go func() {
		_ = server.Serve(listener)
	}()
	return adminURL, nil
}

// Shutdown stops the node administration API.
func (a *Agent) Shutdown(ctx context.Context) error {
	a.mu.Lock()
	server := a.server
	cancel := a.cancel
	a.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if server == nil {
		return nil
	}
	return server.Shutdown(ctx)
}

func (a *Agent) heartbeat(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = a.Report(ctx)
		}
	}
}

// Handler is the node-local administration API.
func (a *Agent) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "node_id": a.ID})
	})
	mux.HandleFunc("GET /v1/certificate", func(w http.ResponseWriter, _ *http.Request) {
		snapshot, ok := a.manager.Active()
		if !ok {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": certver.ErrNoActiveVersion.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"node_id": a.ID, "certificate": snapshot})
	})
	mux.HandleFunc("GET /v1/versions", func(w http.ResponseWriter, _ *http.Request) {
		versions, err := a.manager.Archived(a.now())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"node_id": a.ID, "versions": versions})
	})
	mux.HandleFunc("POST /v1/certificates", a.handleUpload)
	mux.HandleFunc("POST /v1/activate", a.handleActivate)
	mux.HandleFunc("POST /v1/report", a.handleReport)
	return mux
}

type uploadRequest struct {
	CertPEM string `json:"cert_pem"`
	KeyPEM  string `json:"key_pem"`
}

func (a *Agent) handleUpload(w http.ResponseWriter, r *http.Request) {
	var req uploadRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	snapshot, err := a.manager.Activate([]byte(req.CertPEM), []byte(req.KeyPEM), a.now())
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	reportErr := a.Report(r.Context())
	response := map[string]any{"node_id": a.ID, "certificate": snapshot, "reported": reportErr == nil}
	if reportErr != nil {
		response["report_error"] = reportErr.Error()
	}
	writeJSON(w, http.StatusOK, response)
}

type activateRequest struct {
	Version string `json:"version"`
}

func (a *Agent) handleActivate(w http.ResponseWriter, r *http.Request) {
	var req activateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	snapshot, err := a.manager.ActivateVersion(req.Version, a.now())
	if err != nil {
		writeError(w, http.StatusConflict, err)
		return
	}
	reportErr := a.Report(r.Context())
	response := map[string]any{"node_id": a.ID, "certificate": snapshot, "reported": reportErr == nil}
	if reportErr != nil {
		response["report_error"] = reportErr.Error()
	}
	writeJSON(w, http.StatusOK, response)
}

func (a *Agent) handleReport(w http.ResponseWriter, r *http.Request) {
	if err := a.Report(r.Context()); err != nil {
		writeError(w, http.StatusBadGateway, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "reported", "node_id": a.ID})
}

// Report registers this node and sends its current certificate snapshot.
func (a *Agent) Report(ctx context.Context) error {
	if strings.TrimSpace(a.ControlPlaneURL) == "" {
		return nil
	}
	snapshot, ok := a.manager.Active()
	if !ok {
		return certver.ErrNoActiveVersion
	}
	base := strings.TrimRight(a.ControlPlaneURL, "/")
	adminURL := a.AdminURL()
	if err := a.postJSON(ctx, base+"/v1/nodes", map[string]string{
		"id": a.ID, "admin_url": adminURL,
	}); err != nil {
		return fmt.Errorf("register node: %w", err)
	}

	report := controlplane.Report{
		NodeID:      a.ID,
		Version:     snapshot.Version,
		LeafDigest:  snapshot.LeafDigest,
		ChainDigest: snapshot.ChainDigest,
		Subject:     snapshot.Subject,
		DNSNames:    snapshot.DNSNames,
		NotBefore:   snapshot.NotBefore,
		NotAfter:    snapshot.NotAfter,
		EffectiveAt: snapshot.EffectiveAt,
		ReportedAt:  a.now().UTC(),
	}
	path := base + "/v1/nodes/" + url.PathEscape(a.ID) + "/reports"
	if err := a.postJSON(ctx, path, report); err != nil {
		return fmt.Errorf("report certificate: %w", err)
	}
	return nil
}

func (a *Agent) postJSON(ctx context.Context, endpoint string, value any) error {
	body, err := json.Marshal(value)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var apiErr struct {
			Error string `json:"error"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&apiErr)
		if apiErr.Error == "" {
			apiErr.Error = resp.Status
		}
		return errors.New(apiErr.Error)
	}
	return nil
}

func decodeJSON(w http.ResponseWriter, r *http.Request, target any) error {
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

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]string{"error": err.Error()})
}
