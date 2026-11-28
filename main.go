package main

import (
	"crypto/rand"
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

func main() {
	addr := envOr("PREVIEW_ADDR", ":8080")
	dataDir := envOr("PREVIEW_DATA_DIR", "./data")
	filesDir := envOr("PREVIEW_FILES_DIR", filepath.Join(dataDir, "files"))

	if err := os.MkdirAll(filesDir, 0o755); err != nil {
		log.Fatalf("create files directory: %v", err)
	}

	secret, err := loadOrCreateSecret(filepath.Join(dataDir, "secret.key"))
	if err != nil {
		log.Fatalf("prepare signing secret: %v", err)
	}
	signer, err := NewSigner(secret)
	if err != nil {
		log.Fatalf("init signer: %v", err)
	}
	store, err := NewFileStore(filepath.Join(dataDir, "tokens.json"))
	if err != nil {
		log.Fatalf("init token store: %v", err)
	}

	server := NewServer(signer, store, filesDir)
	httpServer := &http.Server{
		Addr:              addr,
		Handler:           server.Routes(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Printf("one-time preview service listening on %s (files: %s)", addr, filesDir)
	if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("http server: %v", err)
	}
}

// loadOrCreateSecret reads the HMAC secret from a 0600 file or generates a
// new 32-byte random secret on first start so the service is self-contained.
func loadOrCreateSecret(path string) ([]byte, error) {
	if raw, err := os.ReadFile(path); err == nil {
		if len(raw) < 32 {
			return nil, errors.New("stored secret is shorter than 32 bytes")
		}
		return raw, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, secret, 0o600); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, path); err != nil {
		return nil, err
	}
	return secret, nil
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
