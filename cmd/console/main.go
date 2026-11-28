// Command console runs the OIDC redirect URI whitelist admin API.
package main

import (
	"flag"
	"log"
	"net/http"
	"os"

	"example.com/oidc-console/internal/callback"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8080", "listen address")
	whitelistPath := flag.String("whitelist", "fixtures/whitelist.json", "path to whitelist JSON fixture")
	storePath := flag.String("store", "fixtures/apps.json", "path to the application store JSON file")
	secretFile := flag.String("secret-file", "", "optional file with the HMAC secret for confirmation tokens")
	flag.Parse()

	wl, err := callback.LoadWhitelistFile(*whitelistPath)
	if err != nil {
		log.Fatalf("load whitelist: %v", err)
	}
	store, err := callback.OpenStore(*storePath)
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	var secret []byte
	if *secretFile != "" {
		secret, err = os.ReadFile(*secretFile)
		if err != nil {
			log.Fatalf("read secret: %v", err)
		}
	}
	svc, err := callback.NewService(store, wl, secret)
	if err != nil {
		log.Fatalf("init service: %v", err)
	}

	log.Printf("oidc-console listening on %s (whitelist=%s store=%s)", *addr, *whitelistPath, *storePath)
	log.Fatal(http.ListenAndServe(*addr, callback.NewServer(svc)))
}
