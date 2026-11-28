// Command pkgrepo runs the internal package repository as a single
// Go service process using only the standard library.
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

	"pkgrepo/internal/httpapi"
	"pkgrepo/internal/service"
)

func main() {
	addr := flag.String("addr", envOr("PKGREPO_ADDR", ":8080"), "HTTP listen address")
	dataDir := flag.String("data", envOr("PKGREPO_DATA", "./data"), "data directory")
	tokensPath := flag.String("tokens", envOr("PKGREPO_TOKENS", "./config/tokens.json"), "bearer token file")
	cooldown := flag.Duration("cooldown", 7*24*time.Hour, "deletion cooling-off period")
	flag.Parse()

	tokens, err := httpapi.LoadTokens(*tokensPath)
	if err != nil {
		log.Fatalf("load tokens %s: %v", *tokensPath, err)
	}

	svc, err := service.New(*dataDir, service.Config{Cooldown: *cooldown})
	if err != nil {
		log.Fatalf("init service: %v", err)
	}

	srv := &http.Server{
		Addr:              *addr,
		Handler:           httpapi.NewRouter(svc, tokens),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		log.Printf("pkgrepo listening on %s (data=%s, cooldown=%s)", *addr, *dataDir, *cooldown)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("http server: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop
	log.Printf("shutdown signal received")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		log.Fatalf("graceful shutdown: %v", err)
	}
	log.Printf("stopped")
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
