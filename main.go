package main

import (
	"log"
	"net/http"
	"os"
)

func main() {
	dir := os.Getenv("TEAMSHARE_DATA")
	if dir == "" {
		dir = "data"
	}
	addr := os.Getenv("TEAMSHARE_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	store, err := OpenStore(dir, nil)
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	log.Printf("teamshare listening on %s, data dir %s", addr, dir)
	log.Fatal(http.ListenAndServe(addr, NewServer(store)))
}
