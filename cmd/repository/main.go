package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"internalpackagerepo/pkg/repository"
)

func main() {
	addr := flag.String("addr", envOr("REPO_ADDR", ":8080"), "HTTP listen address")
	dataDir := flag.String("data", envOr("REPO_DATA_DIR", "./packages"), "package data directory")
	flag.Parse()

	adminToken := os.Getenv("REPO_ADMIN_TOKEN")
	if adminToken == "" {
		log.Fatal("REPO_ADMIN_TOKEN is required")
	}

	repo, err := repository.LoadDirectory(*dataDir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			log.Fatalf("load packages: %v", err)
		}
		log.Printf("package directory %q does not exist; starting with an empty repository", *dataDir)
		repo = repository.NewRepository()
	}

	handler := repository.NewServer(repo, adminToken).Handler()
	server := &http.Server{
		Addr:              *addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			log.Printf("shutdown: %v", err)
		}
	}()

	log.Printf("internal package repository listening on %s", *addr)
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("serve: %v", err)
	}
}

func envOr(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}
