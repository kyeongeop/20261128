// Command eimd runs the enterprise identity management console HTTP server.
package main

import (
	"crypto/sha256"
	"log"
	"net/http"
	"os"
	"time"

	"eimconsole/internal/console"
)

func main() {
	addr := os.Getenv("EIMD_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	secret := os.Getenv("EIMD_SIGNING_SECRET")
	if secret == "" {
		secret = "dev-only-signing-secret-change-me"
	}

	store := console.NewStore()
	tenants, admins, apps, users, err := console.DemoData("Passw0rd!")
	if err != nil {
		log.Fatalf("seed data: %v", err)
	}
	store.Seed(tenants, admins, apps, users)

	key := sha256.Sum256([]byte(secret))
	issuer := console.NewTokenIssuer(key[:], time.Hour)
	server := console.NewServer(store, issuer)

	log.Printf("eimd listening on %s", addr)
	if err := http.ListenAndServe(addr, server); err != nil {
		log.Fatal(err)
	}
}
