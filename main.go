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
)

func envOr(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func main() {
	addr := flag.String("addr", envOr("TEAMSHARE_ADDR", ":8080"), "HTTP listen address")
	dataDir := flag.String("data", envOr("TEAMSHARE_DATA", "data"), "state and file storage directory")
	flag.Parse()

	store, err := OpenStore(*dataDir, time.Now)
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	server := &http.Server{
		Addr:              *addr,
		Handler:           NewServer(store),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       90 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			log.Printf("shutdown: %v", err)
		}
	}()

	log.Printf("teamshare listening on %s (data: %s)", *addr, *dataDir)
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("serve: %v", err)
	}
}
