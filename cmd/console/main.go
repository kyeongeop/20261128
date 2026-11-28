package main

import (
	"crypto/rand"
	"log"
	"net/http"
	"os"
	"time"

	"idmconsole/internal/tempgroup"
)

// logNotifier 是默认通知实现：仅写日志，生产可替换为邮件/短信/Webhook 网关。
type logNotifier struct{}

func (logNotifier) Notify(n tempgroup.Notification) error {
	if n.Application != nil {
		log.Printf("app-notify event=%s app=%s url=%s user=%s group=%s",
			n.Event, n.Application.ID, n.To, n.UserID, n.GroupID)
		return nil
	}
	log.Printf("notify [%s] to=%s subject=%q", n.Channel, n.To, n.Subject)
	return nil
}

func main() {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		log.Fatal(err)
	}

	store := tempgroup.NewStore()
	// 单次续期最长 30 天，到期前 24 小时发送提醒。
	svc := tempgroup.NewService(store, logNotifier{}, secret, 30*24*time.Hour, 24*time.Hour)

	stop := make(chan struct{})
	defer close(stop)
	go svc.StartMaintenance(time.Minute, stop)

	addr := os.Getenv("ADDR")
	if addr == "" {
		addr = ":8080"
	}
	log.Printf("identity console (temporary group membership) listening on %s", addr)
	log.Fatal(http.ListenAndServe(addr, tempgroup.NewHandler(svc)))
}
