package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"teamfiles/cleanup"
)

func main() {
	addr := flag.String("addr", envOrDefault("TEAMFILES_ADDR", ":8080"), "HTTP listen address")
	root := flag.String("root", envOrDefault("TEAMFILES_ROOT", "./shared"), "shared files root")
	dataDir := flag.String("data", envOrDefault("TEAMFILES_DATA_DIR", "./data"), "JSON data directory")
	stateDir := flag.String("state", envOrDefault("TEAMFILES_STATE_DIR", "./state"), "cleanup state directory")
	permissionsPath := flag.String("permissions", "", "permissions JSON file (default DATA/permissions.json)")
	usersPath := flag.String("users", "", "users JSON file (default DATA/users.json)")
	resourcesPath := flag.String("resources", "", "optional resource catalog JSON file (default DATA/resources.json)")
	flag.Parse()

	if *permissionsPath == "" {
		*permissionsPath = filepath.Join(*dataDir, "permissions.json")
	}
	if *usersPath == "" {
		*usersPath = filepath.Join(*dataDir, "users.json")
	}
	if *resourcesPath == "" {
		*resourcesPath = filepath.Join(*dataDir, "resources.json")
	}
	if err := os.MkdirAll(*root, 0o750); err != nil {
		log.Fatalf("create shared root: %v", err)
	}
	if err := os.MkdirAll(*stateDir, 0o750); err != nil {
		log.Fatalf("create state directory: %v", err)
	}

	logger := log.New(os.Stdout, "teamfiles ", log.LstdFlags|log.LUTC)
	store := cleanup.NewJSONStore(*permissionsPath, *usersPath, *resourcesPath, *stateDir)
	engine, err := cleanup.NewEngine(cleanup.EngineConfig{
		Root:        *root,
		Permissions: store,
		Users:       store,
		Resources:   store,
		State:       store,
	})
	if err != nil {
		log.Fatalf("create cleanup engine: %v", err)
	}

	server := &http.Server{
		Addr:              *addr,
		Handler:           cleanup.NewHandlerWithLogger(engine, logger),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      2 * time.Minute,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			logger.Printf("HTTP shutdown: %v", err)
		}
	}()

	logger.Printf("listening on %s root=%s permissions=%s users=%s state=%s", *addr, *root, *permissionsPath, *usersPath, *stateDir)
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Fatalf("HTTP server: %v", err)
	}
}

func envOrDefault(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}
