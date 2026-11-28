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

	"enterprise-console/internal/console"
)

func main() {
	address := flag.String("addr", ":8080", "HTTP listen address")
	dataPath := flag.String("data", "data/identity.json", "identity JSON data file")
	userID := flag.String("user", "usr_001", "default demo user")
	flag.Parse()

	service, err := openService(*dataPath)
	if err != nil {
		log.Fatalf("open identity store: %v", err)
	}

	server := &http.Server{
		Addr:              *address,
		Handler:           console.NewServer(service, *userID),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	shutdown := make(chan os.Signal, 1)
	signal.Notify(shutdown, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-shutdown
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(ctx); err != nil {
			log.Printf("graceful shutdown: %v", err)
		}
	}()

	log.Printf("device trust console listening on %s (data: %s)", *address, *dataPath)
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("serve console: %v", err)
	}
}

func openService(path string) (*console.Service, error) {
	if _, err := os.Stat(path); err == nil {
		return console.Open(path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return console.NewService(path, console.SeedState(time.Now().UTC()))
}
