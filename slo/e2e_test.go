package slo

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func freePort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port
}

func TestEndToEndBackchannelLogoutOverHTTP(t *testing.T) {
	app := newTestApp(t, "app-e2e")
	app.store.PutSession("user-42", "sess-42", time.Now())

	mgr := newTestManager(t)
	if err := mgr.store.CreateApp(app.config); err != nil {
		t.Fatal(err)
	}
	mgr.store.RegisterSession("sess-42", "user-42", []string{"app-e2e"})
	idp := httptest.NewServer(NewServer(mgr))
	defer idp.Close()

	body, _ := json.Marshal(map[string]string{"session_id": "sess-42"})
	resp, err := http.Post(idp.URL+"/slo/logout", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("logout status = %d", resp.StatusCode)
	}
	var status EventStatus
	if err := json.NewDecoder(resp.Body).Decode(&status); err != nil {
		t.Fatal(err)
	}

	sess, ok := app.store.GetSession("sess-42")
	if !ok || sess.State != SessionLoggedOut {
		t.Fatalf("app session = %+v ok=%v", sess, ok)
	}

	resp2, err := http.Get(fmt.Sprintf("%s/slo/events/%s", idp.URL, status.Event.ID))
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	var queried EventStatus
	if err := json.NewDecoder(resp2.Body).Decode(&queried); err != nil {
		t.Fatal(err)
	}
	if queried.Deliveries[0].State != DeliveryAcked ||
		queried.Deliveries[0].Attempts[0].Channel != ChannelPush {
		t.Fatalf("unexpected delivery record: %+v", queried.Deliveries[0])
	}
}

func TestRetryLoopDeliversAfterOfflineWindow(t *testing.T) {
	port := freePort(t)
	logoutURL := fmt.Sprintf("http://127.0.0.1:%d/backchannel-logout", port)

	mgr := newTestManager(t)
	app := AppConfig{
		ID: "app-window", Name: "window",
		LogoutURL: logoutURL, Secret: []byte("secret"),
	}
	if err := mgr.store.CreateApp(app); err != nil {
		t.Fatal(err)
	}
	mgr.store.RegisterSession("sess-1", "user-1", []string{"app-window"})

	status, err := mgr.InitiateLogout("sess-1")
	if err != nil {
		t.Fatal(err)
	}
	delivery, _ := mgr.store.GetDelivery(status.Event.ID, "app-window")
	if delivery.State != DeliveryPending {
		t.Fatalf("offline app delivery = %q, want pending", delivery.State)
	}
	if delivery.Attempts[0].Success || delivery.Attempts[0].Error == "" {
		t.Fatalf("connection failure must be recorded: %+v", delivery.Attempts[0])
	}

	ctx, cancel := context.WithCancel(context.Background())
	go mgr.RunRetryLoop(ctx, 10*time.Millisecond)

	appStore := NewAppStore("app-window", []byte("secret"))
	appStore.PutSession("user-1", "sess-1", time.Now())
	recovered := httptest.NewUnstartedServer(NewAppHandler(appStore, "idp-test"))
	recovered.Listener.Close()
	listener, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	recovered.Listener = listener
	recovered.Start()
	defer recovered.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		delivery, _ = mgr.store.GetDelivery(status.Event.ID, "app-window")
		if delivery.State == DeliveryAcked {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	cancel()

	if delivery.State != DeliveryAcked {
		t.Fatalf("retry loop did not ack delivery: %+v", delivery)
	}
	if len(delivery.Attempts) < 2 {
		t.Fatalf("expected failed attempt then recovery attempt, got %+v", delivery.Attempts)
	}
	sess, ok := appStore.GetSession("sess-1")
	if !ok || sess.State != SessionLoggedOut {
		t.Fatalf("recovered app session = %+v ok=%v", sess, ok)
	}
}
