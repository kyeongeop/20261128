package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"identity-console/internal/api"
	"identity-console/internal/notify"
	"identity-console/internal/session"
	"identity-console/internal/terminate"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

func main() {
	var (
		addr       = flag.String("addr", ":8080", "HTTP listen address")
		dataDir    = flag.String("data-dir", "data", "directory for JSON data files")
		appsConfig = flag.String("apps-config", "configs/apps.json", "app webhook config file")
		secretFile = flag.String("secret-file", "data/signing.key", "HMAC signing key file")
	)
	flag.Parse()

	secret, err := loadOrCreateSecret(*secretFile)
	if err != nil {
		log.Fatalf("load signing key: %v", err)
	}

	store, err := session.OpenStore(*dataDir)
	if err != nil {
		log.Fatalf("open session store: %v", err)
	}
	endpoints, err := notify.LoadEndpoints(*appsConfig)
	if err != nil {
		log.Fatalf("load app endpoints: %v", err)
	}
	notifier, err := notify.NewNotifier(endpoints, filepath.Join(*dataDir, "retry_queue.json"), 5, 30*time.Second)
	if err != nil {
		log.Fatalf("open retry queue: %v", err)
	}
	conns := session.NewConnectionRegistry()
	svc, err := terminate.NewService(store, conns, notifier, *dataDir)
	if err != nil {
		log.Fatalf("open termination service: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	notifier.StartRetryWorker(ctx, 10*time.Second)

	issuer := session.NewTokenIssuer(secret, 15*time.Minute)
	handler := api.NewServer(store, issuer, conns, svc, notifier)
	httpServer := &http.Server{Addr: *addr, Handler: handler, ReadHeaderTimeout: 10 * time.Second}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
	}()

	log.Printf("identity console listening on %s (data dir: %s)", *addr, *dataDir)
	if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("serve: %v", err)
	}
}

// loadOrCreateSecret reads the HMAC key from disk, generating and
// persisting a random one on first run.
func loadOrCreateSecret(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		return hex.DecodeString(string(data))
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, []byte(hex.EncodeToString(secret)), 0o600); err != nil {
		return nil, err
	}
	return secret, nil
}
