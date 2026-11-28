package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"teamfileshare/internal/guest"
	"teamfileshare/internal/httpapi"
)

func main() {
	addr := flag.String("addr", envOr("ADDR", ":8080"), "HTTP listen address")
	root := flag.String("root", envOr("FILE_ROOT", "testdata/fixtures/workspace"), "team file root directory")
	storePath := flag.String("store", envOr("STORE_PATH", "data/guest-store.json"), "guest store JSON path")
	membersPath := flag.String("members", envOr("MEMBERS_PATH", "testdata/fixtures/members.json"), "members fixture path")
	syncInterval := flag.Duration("sync-interval", 5*time.Second, "directory synchronization interval")
	flag.Parse()

	members, err := httpapi.LoadMembers(*membersPath)
	if err != nil {
		log.Fatalf("load members: %v", err)
	}
	store, err := guest.OpenStore(*storePath)
	if err != nil {
		log.Fatalf("open guest store: %v", err)
	}
	service := guest.NewService(store, *root)

	if _, err := service.SyncOnce(); err != nil {
		log.Fatalf("initial directory sync: %v", err)
	}
	service.StartSyncLoop(*syncInterval)

	server := &http.Server{
		Addr:              *addr,
		Handler:           httpapi.NewServer(service, members).Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	go func() {
		log.Printf("team file share listening on %s (root=%s)", *addr, *root)
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("http server: %v", err)
		}
	}()

	<-stop
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		log.Fatalf("graceful shutdown: %v", err)
	}
	fmt.Println("server stopped")
}

func envOr(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}
