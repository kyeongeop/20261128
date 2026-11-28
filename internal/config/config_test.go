package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadResolvesRelativePathsAgainstBaseDir(t *testing.T) {
	workDir := t.TempDir()
	configDir := filepath.Join(workDir, "configs")
	if err := os.MkdirAll(configDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	configJSON := `{
	  "baseDir": ".",
	  "listen": ":8443",
	  "certRoots": ["certs/sites-a"],
	  "hosts": [
	    {"domain": "www.example", "certFile": "certs/sites-a/www.crt",
	     "keyFile": "certs/sites-a/www.key"}
	  ]
	}`
	configPath := filepath.Join(configDir, "gateway.json")
	if err := os.WriteFile(configPath, []byte(configJSON), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(wd)
	if err := os.Chdir(workDir); err != nil {
		t.Fatalf("chdir: %v", err)
	}

	cfg, err := Load("configs/gateway.json")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	wantCert := filepath.Join(workDir, "certs", "sites-a", "www.crt")
	if cfg.Hosts[0].CertFile != wantCert {
		t.Fatalf("cert path = %q, want %q", cfg.Hosts[0].CertFile, wantCert)
	}
	if cfg.CertRoots[0] != filepath.Join(workDir, "certs", "sites-a") {
		t.Fatalf("cert root = %q", cfg.CertRoots[0])
	}
}
