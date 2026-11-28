package slo

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type testApp struct {
	server  *httptest.Server
	handler *AppHandler
	store   *AppStore
	config  AppConfig
}

func newTestApp(t *testing.T, appID string) *testApp {
	t.Helper()
	secret := []byte("secret-" + appID)
	store := NewAppStore(appID, secret)
	handler := NewAppHandler(store, "idp-test")
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return &testApp{
		server:  server,
		handler: handler,
		store:   store,
		config: AppConfig{
			ID:        appID,
			Name:      appID,
			LogoutURL: server.URL + "/backchannel-logout",
			Secret:    secret,
		},
	}
}

func newTestManager(t *testing.T) *Manager {
	t.Helper()
	return NewManager(NewMemoryStore(), ManagerConfig{
		Issuer:      "idp-test",
		HTTPTimeout: time.Second,
		MaxAttempts: 3,
	})
}

func TestInitiateLogoutDeliversAndAcksAllApps(t *testing.T) {
	mgr := newTestManager(t)
	app1 := newTestApp(t, "app-1")
	app2 := newTestApp(t, "app-2")
	if err := mgr.store.CreateApp(app1.config); err != nil {
		t.Fatal(err)
	}
	if err := mgr.store.CreateApp(app2.config); err != nil {
		t.Fatal(err)
	}
	mgr.store.RegisterSession("sess-1", "user-1", []string{"app-1", "app-2"})
	app1.store.PutSession("user-1", "sess-1", time.Now())
	app2.store.PutSession("user-1", "sess-1", time.Now())

	status, err := mgr.InitiateLogout("sess-1")
	if err != nil {
		t.Fatalf("InitiateLogout: %v", err)
	}
	if len(status.Deliveries) != 2 {
		t.Fatalf("deliveries = %d, want 2", len(status.Deliveries))
	}
	for _, d := range status.Deliveries {
		if d.State != DeliveryAcked {
			t.Fatalf("delivery to %s state = %q, want acked", d.AppID, d.State)
		}
		if len(d.Attempts) != 1 || !d.Attempts[0].Success || d.Attempts[0].Channel != ChannelPush {
			t.Fatalf("unexpected attempts for %s: %+v", d.AppID, d.Attempts)
		}
		if d.AckedAt == nil {
			t.Fatalf("delivery to %s missing acked_at", d.AppID)
		}
	}

	for _, app := range []*testApp{app1, app2} {
		sess, ok := app.store.GetSession("sess-1")
		if !ok || sess.State != SessionLoggedOut {
			t.Fatalf("app %s session = %+v ok=%v, want logged_out", app.config.ID, sess, ok)
		}
	}

	persisted, err := mgr.EventStatus(status.Event.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(persisted.Deliveries) != 2 {
		t.Fatalf("persisted deliveries = %d", len(persisted.Deliveries))
	}
}

func TestInitiateLogoutUnknownSession(t *testing.T) {
	mgr := newTestManager(t)
	if _, err := mgr.InitiateLogout("nope"); err != ErrSessionUnknown {
		t.Fatalf("err = %v, want ErrSessionUnknown", err)
	}
}

func TestAckIsIdempotent(t *testing.T) {
	mgr := newTestManager(t)
	app := newTestApp(t, "app-1")
	if err := mgr.store.CreateApp(app.config); err != nil {
		t.Fatal(err)
	}
	mgr.store.RegisterSession("sess-1", "user-1", []string{"app-1"})

	status, err := mgr.InitiateLogout("sess-1")
	if err != nil {
		t.Fatal(err)
	}
	evtID := status.Event.ID
	delivery, _ := mgr.store.GetDelivery(evtID, "app-1")
	attemptsBefore := len(delivery.Attempts)

	first, err := mgr.Ack("app-1", evtID, ChannelPull)
	if err != nil {
		t.Fatal(err)
	}
	second, err := mgr.Ack("app-1", evtID, ChannelPull)
	if err != nil {
		t.Fatal(err)
	}
	if first.State != DeliveryAcked || second.State != DeliveryAcked {
		t.Fatalf("states = %q, %q", first.State, second.State)
	}
	if len(second.Attempts) != attemptsBefore {
		t.Fatalf("idempotent ack must not append attempts: before=%d after=%d",
			attemptsBefore, len(second.Attempts))
	}

	if _, err := mgr.Ack("app-1", "missing-event", ChannelPull); err != ErrEventNotFound {
		t.Fatalf("err = %v, want ErrEventNotFound", err)
	}
}

func TestHTTPEndpointsLogoutAndStatus(t *testing.T) {
	mgr := newTestManager(t)
	app := newTestApp(t, "app-1")
	if err := mgr.store.CreateApp(app.config); err != nil {
		t.Fatal(err)
	}
	mgr.store.RegisterSession("sess-9", "user-9", []string{"app-1"})
	app.store.PutSession("user-9", "sess-9", time.Now())
	server := httptest.NewServer(NewServer(mgr))
	defer server.Close()

	resp, err := http.Post(server.URL+"/slo/logout", "application/json",
		jsonReader(map[string]string{"session_id": "sess-9"}))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("logout status = %d", resp.StatusCode)
	}
	var status EventStatus
	if err := json.NewDecoder(resp.Body).Decode(&status); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	resp2, err := http.Get(server.URL + "/slo/events/" + status.Event.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("event status = %d", resp2.StatusCode)
	}
	var stored EventStatus
	if err := json.NewDecoder(resp2.Body).Decode(&stored); err != nil {
		t.Fatal(err)
	}
	if len(stored.Deliveries) != 1 || stored.Deliveries[0].State != DeliveryAcked {
		t.Fatalf("unexpected stored status: %+v", stored)
	}
}

func jsonReader(v any) *bytes.Reader {
	b, _ := json.Marshal(v)
	return bytes.NewReader(b)
}
