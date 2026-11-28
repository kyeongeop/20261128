package preview_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"local/tlsgateway/internal/config"
	"local/tlsgateway/internal/demo"
	"local/tlsgateway/internal/preview"
)

func TestPreviewIsRepeatableAndReadOnly(t *testing.T) {
	cfg := loadDemoConfig(t)
	beforeCert := readFile(t, cfg.Resolve(cfg.Certificates[0].CertFile))
	beforeKey := readFile(t, cfg.Resolve(cfg.Certificates[0].KeyFile))

	engine := preview.NewEngine(cfg)
	first, err := engine.Run(context.Background(), "")
	if err != nil {
		t.Fatalf("first preview: %v", err)
	}
	second, err := engine.Run(context.Background(), "")
	if err != nil {
		t.Fatalf("second preview: %v", err)
	}
	firstJSON, _ := json.Marshal(first)
	secondJSON, _ := json.Marshal(second)
	if string(firstJSON) != string(secondJSON) {
		t.Fatalf("preview output is not repeatable\nfirst:  %s\nsecond: %s", firstJSON, secondJSON)
	}
	if first.ResultID != second.ResultID || first.Candidate.ChainSHA256 != second.Candidate.ChainSHA256 {
		t.Fatalf("candidate chain changed between runs")
	}
	if !first.Passed || first.Status != "pass" {
		t.Fatalf("expected demo preview to pass, got %s failures=%v", first.Status, first.BlockingFailures)
	}
	if len(first.AffectedClients) != 4 {
		t.Fatalf("expected 4 affected api clients, got %d", len(first.AffectedClients))
	}
	assertClient(t, first, "web-console", "pass", false)
	assertClient(t, first, "mobile-app", "pass", false)
	assertClient(t, first, "legacy-scanner", "fail", false)
	assertClient(t, first, "pinned-robot", "fail", false)

	if got := readFile(t, cfg.Resolve(cfg.Certificates[0].CertFile)); string(got) != string(beforeCert) {
		t.Fatal("preview modified the production certificate")
	}
	if got := readFile(t, cfg.Resolve(cfg.Certificates[0].KeyFile)); string(got) != string(beforeKey) {
		t.Fatal("preview modified the production key")
	}

	stored, err := preview.LoadResult(cfg, first.CertificateID)
	if err != nil {
		t.Fatalf("load stored preview: %v", err)
	}
	if stored.ResultID != first.ResultID {
		t.Fatalf("stored result id %s != returned %s", stored.ResultID, first.ResultID)
	}
}

func TestRequiredClientFailureBlocksPreview(t *testing.T) {
	cfg := loadDemoConfig(t)
	for i := range cfg.Clients {
		if cfg.Clients[i].ID == "pinned-robot" {
			cfg.Clients[i].Optional = false
		}
	}
	result, err := preview.NewEngine(cfg).Run(context.Background(), "")
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	if result.Passed || result.Status != "fail" {
		t.Fatalf("expected failed preview, got %+v", result)
	}
	if len(result.BlockingFailures) != 1 || result.BlockingFailures[0] != "pinned-robot" {
		t.Fatalf("unexpected blocking failures: %v", result.BlockingFailures)
	}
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

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return raw
}

func assertClient(t *testing.T, result *preview.Result, id, status string, blocking bool) {
	t.Helper()
	for _, client := range result.AffectedClients {
		if client.ClientID != id {
			continue
		}
		if client.Status != status || client.Blocking != blocking {
			t.Fatalf("client %s: got status=%s blocking=%t, want status=%s blocking=%t (%s)",
				id, client.Status, client.Blocking, status, blocking, client.Reason)
		}
		return
	}
	t.Fatalf("client %s not found in affected clients", id)
}
