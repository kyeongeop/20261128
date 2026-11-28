package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"teamfileshare/internal/fileshare"
)

func main() {
	cfg := fileshare.Config{
		SharedDir:  envOrDefault("SHARED_DIR", "data/shared"),
		AdminDir:   envOrDefault("ADMIN_DIR", "data/admin"),
		AdminToken: os.Getenv("ADMIN_TOKEN"),
	}
	server, err := fileshare.NewServer(cfg)
	if err != nil {
		log.Fatalf("init server: %v", err)
	}
	defer server.Close()

	httpServer := &http.Server{
		Addr:              envOrDefault("ADDR", ":8080"),
		Handler:           server,
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		log.Printf("team file sharing server listening on %s", httpServer.Addr)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("http server: %v", err)
		}
	}()

	<-ctx.Done()
	log.Println("shutdown signal received")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		log.Printf("graceful shutdown failed: %v", err)
	}
}

func envOrDefault(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}
