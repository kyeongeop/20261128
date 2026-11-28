package main

import (
	"crypto/rand"
	"log"
	"net/http"
	"os"
	"time"

	"idmconsole/internal/mfareset"
)

// logNotifier 是默认通知实现：仅写日志，生产可替换为邮件/短信网关。
type logNotifier struct{}

func (logNotifier) Notify(n mfareset.Notification) error {
	log.Printf("notify [%s] to=%s subject=%q", n.Channel, n.To, n.Subject)
	return nil
}

func main() {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		log.Fatal(err)
	}
	svc := mfareset.NewService(mfareset.NewStore(), logNotifier{}, secret, 24*time.Hour)

	addr := os.Getenv("ADDR")
	if addr == "" {
		addr = ":8080"
	}
	log.Printf("identity console listening on %s", addr)
	log.Fatal(http.ListenAndServe(addr, mfareset.NewHandler(svc)))
}
