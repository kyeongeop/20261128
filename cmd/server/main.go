package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"example.com/internal-package-repository/internal/httpapi"
	"example.com/internal-package-repository/internal/repository"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	address := os.Getenv("ADDR")
	if address == "" {
		address = ":8080"
	}

	store := repository.NewStoreWithOptions(repository.Options{
		TrustedBuilders: trustedBuilders(os.Getenv("TRUSTED_BUILDERS")),
	})
	server := &http.Server{
		Addr:              address,
		Handler:           httpapi.NewHandler(store),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			logger.Error("shutdown failed", "error", err)
		}
	}()

	logger.Info("internal package repository listening", "address", address)
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Error("server failed", "error", err)
		os.Exit(1)
	}
}

func trustedBuilders(value string) []string {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	builders := make([]string, 0)
	for _, builder := range strings.Split(value, ",") {
		if builder = strings.TrimSpace(builder); builder != "" {
			builders = append(builders, builder)
		}
	}
	return builders
}
