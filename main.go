// Command recovery-console runs the enterprise identity-management
// "account recovery code rotation" console as a single Go process built
// entirely on the standard library (net/http, crypto/*, encoding/json).
package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"recovery-console/internal/security"
	"recovery-console/internal/service"
	"recovery-console/internal/store"
	"recovery-console/internal/web"
)

type config struct {
	addr         string
	dataPath     string
	keyPath      string
	keyEnv       string
	cookieSecure bool
}

func loadConfig() config {
	c := config{
		addr:         env("RC_ADDR", ":8080"),
		dataPath:     env("RC_DATA_FILE", "data/recovery.json"),
		keyPath:      env("RC_KEY_FILE", "data/master.key"),
		keyEnv:       "RC_MASTER_KEY",
		cookieSecure: os.Getenv("RC_COOKIE_SECURE") == "1",
	}
	return c
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func main() {
	cfg := loadConfig()

	masterKey, err := security.LoadOrCreateMasterKey(cfg.keyEnv, cfg.keyPath)
	if err != nil {
		log.Fatalf("load master key: %v", err)
	}
	dataStore, err := store.Open(cfg.dataPath)
	if err != nil {
		log.Fatalf("open data store: %v", err)
	}
	svc := &service.Service{Store: dataStore, Key: masterKey}

	seedUsers(svc)

	handler, err := web.NewServer(svc, web.Config{
		SessionTTL:   30 * time.Minute,
		CookieSecure: cfg.cookieSecure,
	})
	if err != nil {
		log.Fatalf("build server: %v", err)
	}

	srv := &http.Server{
		Addr:              cfg.addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		log.Printf("recovery console listening on %s", cfg.addr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("http server: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop
	log.Println("shutdown signal received")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		log.Printf("graceful shutdown: %v", err)
	}
}

// seedUsers provisions demo accounts on first start. Override the passwords
// with RC_ADMIN_PASSWORD / RC_USER_PASSWORD in any real deployment.
func seedUsers(svc *service.Service) {
	type seed struct {
		username, display, passwordEnv, defaultPassword string
		admin                                           bool
	}
	seeds := []seed{
		{"admin", "Directory Administrator", "RC_ADMIN_PASSWORD", "admin-change-me", true},
		{"alice", "Alice Zhang", "RC_USER_PASSWORD", "alice-change-me", false},
	}
	for _, s := range seeds {
		password := env(s.passwordEnv, s.defaultPassword)
		if err := svc.CreateUser(s.username, s.display, password, s.admin); err != nil {
			if !strings.Contains(err.Error(), "already exists") {
				log.Printf("seed %s: %v", s.username, err)
			}
		} else {
			log.Printf("seeded user %q (admin=%v)", s.username, s.admin)
		}
	}
}
