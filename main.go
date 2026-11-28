// Command pkgsrv runs the internal package repository and audit log service.
// All data is stored as files under -data; no cloud services are used.
package main

import (
	"flag"
	"log"
	"net/http"

	"pkgsrv/internal/httpserver"
)

func main() {
	addr := flag.String("addr", ":8080", "HTTP listen address")
	dataDir := flag.String("data", "./data", "directory for audit logs and package blobs")
	flag.Parse()

	handler, err := httpserver.New(*dataDir)
	if err != nil {
		log.Fatalf("startup failed: %v", err)
	}

	log.Printf("package repository listening on %s, data at %s", *addr, *dataDir)
	if err := http.ListenAndServe(*addr, handler); err != nil {
		log.Fatalf("server stopped: %v", err)
	}
}
