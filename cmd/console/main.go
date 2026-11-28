package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"idconsole/slo"
)

func main() {
	store := slo.NewMemoryStore()
	mgr := slo.NewManager(store, slo.ManagerConfig{
		Issuer:      "https://idp.example.com",
		HTTPTimeout: 3 * time.Second,
		MaxAttempts: 5,
	})

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go mgr.RunRetryLoop(ctx, 15*time.Second)

	server := &http.Server{
		Addr:              ":8080",
		Handler:           slo.NewServer(mgr),
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()

	log.Printf("SLO console listening on %s", server.Addr)
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
		os.Exit(1)
	}
}
