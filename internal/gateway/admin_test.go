package gateway

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"local/tlsgateway/internal/config"
	"local/tlsgateway/internal/demo"
	"local/tlsgateway/internal/preview"
	"local/tlsgateway/internal/renewal"
)

func TestAdminPreviewThenApply(t *testing.T) {
	cfg := loadDemoConfig(t)
	service, err := New(cfg)
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	server := httptest.NewServer(service.adminHandler())
	defer server.Close()

	previewResult := postPreview(t, server.URL)
	if !previewResult.Passed {
		t.Fatalf("preview failed: %v", previewResult.BlockingFailures)
	}
	renewalResult := postApply(t, server.URL)
	if renewalResult.PreviewResultID != previewResult.ResultID {
		t.Fatalf("renewal used preview %s, want %s", renewalResult.PreviewResultID, previewResult.ResultID)
	}

	resp, err := http.Get(server.URL + "/api/certificates")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var statuses []struct {
		ID  string `json:"id"`
		Due bool   `json:"due"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&statuses); err != nil {
		t.Fatal(err)
	}
	for _, status := range statuses {
		if status.ID == "api" && status.Due {
			t.Fatal("api remains due after renewal")
		}
	}
}

func TestAdminBlocksFailedPreview(t *testing.T) {
	cfg := loadDemoConfig(t)
	for i := range cfg.Clients {
		if cfg.Clients[i].ID == "pinned-robot" {
			cfg.Clients[i].Optional = false
		}
	}
	service, err := New(cfg)
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	server := httptest.NewServer(service.adminHandler())
	defer server.Close()

	resp, err := http.Post(server.URL+"/api/renewals/preview", "application/json", bytes.NewBufferString(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("preview status = %d, want %d", resp.StatusCode, http.StatusUnprocessableEntity)
	}

	resp2, err := http.Post(server.URL+"/api/renewals/apply", "application/json", bytes.NewBufferString(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusConflict {
		t.Fatalf("apply status = %d, want %d", resp2.StatusCode, http.StatusConflict)
	}
}

func TestCertificateSelectionBySNI(t *testing.T) {
	cfg := loadDemoConfig(t)
	service, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := service.certificateForHello(&tls.ClientHelloInfo{ServerName: "admin.local"})
	if err != nil {
		t.Fatal(err)
	}
	if cert.Leaf.Subject.CommonName != "admin.local" {
		t.Fatalf("selected %q for admin.local", cert.Leaf.Subject.CommonName)
	}
}

func TestAdminRequiresLoopback(t *testing.T) {
	if err := requireLoopback("0.0.0.0:8080", "admin_listen"); err == nil {
		t.Fatal("expected non-loopback admin address to be rejected")
	}
	if err := requireLoopback("127.0.0.1:8080", "admin_listen"); err != nil {
		t.Fatalf("loopback address rejected: %v", err)
	}
}

func postPreview(t *testing.T, baseURL string) *preview.Result {
	t.Helper()
	resp, err := http.Post(baseURL+"/api/renewals/preview", "application/json", bytes.NewBufferString(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("preview status = %d", resp.StatusCode)
	}
	var result preview.Result
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	return &result
}

func postApply(t *testing.T, baseURL string) *renewal.Result {
	t.Helper()
	resp, err := http.Post(baseURL+"/api/renewals/apply", "application/json", bytes.NewBufferString(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("apply status = %d", resp.StatusCode)
	}
	var result renewal.Result
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	return &result
}

func loadDemoConfig(t *testing.T) *config.Config {
	t.Helper()
	dir := t.TempDir()
	if err := demo.Init(dir, false); err != nil {
		t.Fatalf("init demo: %v", err)
	}
	cfg, err := config.Load(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	return cfg
}
