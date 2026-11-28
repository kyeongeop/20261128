package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"sharedfolders/internal/store"
	"sharedfolders/internal/web"
)

func main() {
	addr := flag.String("addr", envOr("ADDR", ":8080"), "HTTP listen address")
	dataPath := flag.String("data", envOr("DATA_FILE", "data/state.json"), "JSON state file")
	flag.Parse()

	data, err := store.Open(*dataPath)
	if err != nil {
		log.Fatalf("open state: %v", err)
	}
	app, err := web.New(data)
	if err != nil {
		log.Fatalf("create server: %v", err)
	}
	server := &http.Server{
		Addr:              *addr,
		Handler:           app.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	fmt.Printf("shared folders listening on http://localhost%s (data: %s)\n", displayAddr(*addr), *dataPath)
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}

func envOr(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func displayAddr(addr string) string {
	if len(addr) > 0 && addr[0] == ':' {
		return addr
	}
	return ":" + addr
}
