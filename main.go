package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"enterpriseidentity/internal/identity"
	"enterpriseidentity/internal/web"
)

func main() {
	addr := flag.String("addr", envOr("SAML_CONSOLE_ADDR", ":8080"), "HTTP listen address")
	dataPath := flag.String("data", envOr("SAML_CONSOLE_DATA", "data/identity-state.json"), "JSON state file path")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))
	store, err := identity.NewStore(*dataPath, time.Now)
	if err != nil {
		logger.Error("load identity state", "error", err)
		os.Exit(1)
	}
	if err := store.Refresh(); err != nil {
		logger.Error("refresh certificate state", "error", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go refreshCertificates(ctx, store, logger)

	server := &http.Server{
		Addr:              *addr,
		Handler:           web.NewServer(store),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			logger.Error("shutdown HTTP server", "error", err)
		}
	}()

	logger.Info("SAML identity console started", "addr", *addr, "data", *dataPath)
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Error("serve SAML identity console", "error", err)
		os.Exit(1)
	}
}

func refreshCertificates(ctx context.Context, store *identity.Store, logger *slog.Logger) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := store.Refresh(); err != nil {
				logger.Error("refresh certificate state", "error", err)
			}
		}
	}
}

func envOr(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}
