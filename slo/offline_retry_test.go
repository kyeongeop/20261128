package slo

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

type flakyApp struct {
	mu        sync.Mutex
	failUntil int
	calls     int
	status    int
}

func (f *flakyApp) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.calls++
		if f.calls <= f.failUntil {
			f.status = http.StatusServiceUnavailable
			http.Error(w, "offline", http.StatusServiceUnavailable)
			return
		}
		f.status = http.StatusOK
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}
}

func (f *flakyApp) snapshot() (calls int, lastStatus int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls, f.status
}

func TestRetryRecordsFailuresThenAcksOnRecovery(t *testing.T) {
	mgr := newTestManager(t)
	flaky := &flakyApp{failUntil: 2}
	server := httptest.NewServer(flaky.handler())
	defer server.Close()

	app := AppConfig{
		ID: "app-offline", Name: "offline",
		LogoutURL: server.URL + "/backchannel-logout",
		Secret:    []byte("secret"),
	}
	if err := mgr.store.CreateApp(app); err != nil {
		t.Fatal(err)
	}
	mgr.store.RegisterSession("sess-1", "user-1", []string{"app-offline"})

	status, err := mgr.InitiateLogout("sess-1")
	if err != nil {
		t.Fatal(err)
	}
	evtID := status.Event.ID

	delivery, _ := mgr.store.GetDelivery(evtID, "app-offline")
	if delivery.State != DeliveryPending {
		t.Fatalf("initial state = %q, want pending", delivery.State)
	}
	if len(delivery.Attempts) != 1 || delivery.Attempts[0].Success ||
		delivery.Attempts[0].Status != http.StatusServiceUnavailable {
		t.Fatalf("first attempt must record failure: %+v", delivery.Attempts)
	}

	firstRetry := mgr.RetryPending()
	if len(firstRetry) != 1 {
		t.Fatalf("RetryPending returned %d deliveries", len(firstRetry))
	}
	delivery, _ = mgr.store.GetDelivery(evtID, "app-offline")
	if delivery.State != DeliveryPending || len(delivery.Attempts) != 2 {
		t.Fatalf("after first retry: state=%q attempts=%d", delivery.State, len(delivery.Attempts))
	}

	secondRetry := mgr.RetryPending()
	delivery = secondRetry[0]
	if delivery.State != DeliveryAcked {
		t.Fatalf("after recovery state = %q, want acked", delivery.State)
	}
	if len(delivery.Attempts) != 3 || !delivery.Attempts[2].Success {
		t.Fatalf("final attempt must succeed: %+v", delivery.Attempts)
	}

	if pending := mgr.RetryPending(); len(pending) != 0 {
		t.Fatalf("acked delivery must not be retried, got %d", len(pending))
	}

	calls, _ := flaky.snapshot()
	if calls != 3 {
		t.Fatalf("app call count = %d, want 3", calls)
	}
}

func TestRetryStopsAfterMaxAttempts(t *testing.T) {
	mgr := newTestManager(t)
	flaky := &flakyApp{failUntil: 100}
	server := httptest.NewServer(flaky.handler())
	defer server.Close()

	app := AppConfig{
		ID: "app-dead", Name: "dead",
		LogoutURL: server.URL + "/backchannel-logout",
		Secret:    []byte("secret"),
	}
	if err := mgr.store.CreateApp(app); err != nil {
		t.Fatal(err)
	}
	mgr.store.RegisterSession("sess-1", "user-1", []string{"app-dead"})

	status, _ := mgr.InitiateLogout("sess-1")
	mgr.RetryPending()
	mgr.RetryPending()

	delivery, _ := mgr.store.GetDelivery(status.Event.ID, "app-dead")
	if len(delivery.Attempts) != mgr.cfg.MaxAttempts {
		t.Fatalf("attempts = %d, want cap %d", len(delivery.Attempts), mgr.cfg.MaxAttempts)
	}

	mgr.RetryPending()
	delivery, _ = mgr.store.GetDelivery(status.Event.ID, "app-dead")
	if len(delivery.Attempts) != mgr.cfg.MaxAttempts {
		t.Fatalf("retry must stop at cap, attempts = %d", len(delivery.Attempts))
	}

	calls, _ := flaky.snapshot()
	if calls != mgr.cfg.MaxAttempts {
		t.Fatalf("app calls = %d, want %d", calls, mgr.cfg.MaxAttempts)
	}

	pending := mgr.RetryPending()
	if len(pending) != 1 || pending[0].State != DeliveryPending {
		t.Fatalf("exhausted delivery stays pending for pull fallback: %+v", pending)
	}
}

func TestPullBacklogAndAckAfterRecovery(t *testing.T) {
	mgr := newTestManager(t)
	flaky := &flakyApp{failUntil: 100}
	server := httptest.NewServer(flaky.handler())
	defer server.Close()

	appCfg := AppConfig{
		ID: "app-pull", Name: "pull",
		LogoutURL: server.URL + "/backchannel-logout",
		Secret:    []byte("pull-secret"),
	}
	if err := mgr.store.CreateApp(appCfg); err != nil {
		t.Fatal(err)
	}
	mgr.store.RegisterSession("sess-1", "user-1", []string{"app-pull"})
	status, _ := mgr.InitiateLogout("sess-1")

	appStore := NewAppStore("app-pull", []byte("pull-secret"))
	handler := NewAppHandler(appStore, "idp-test")

	pulled, err := mgr.PullEvents("app-pull")
	if err != nil {
		t.Fatal(err)
	}
	if len(pulled) != 1 || pulled[0].Event.ID != status.Event.ID {
		t.Fatalf("unexpected backlog: %+v", pulled)
	}

	claims, err := handler.VerifyLogoutToken(pulled[0].Token)
	if err != nil {
		t.Fatalf("pulled token verification failed: %v", err)
	}
	appStore.PutSession("user-1", "sess-1", time.Now())
	duplicate, state, found := appStore.Process(claims, time.Now().UTC())
	if duplicate || !found || state != SessionActive {
		t.Fatalf("first pull processing: duplicate=%v state=%q found=%v", duplicate, state, found)
	}
	sess, _ := appStore.GetSession("sess-1")
	if sess.State != SessionLoggedOut {
		t.Fatalf("pulled event must log out session, got %q", sess.State)
	}

	if _, err := mgr.Ack("app-pull", status.Event.ID, ChannelPull); err != nil {
		t.Fatal(err)
	}
	delivery, _ := mgr.store.GetDelivery(status.Event.ID, "app-pull")
	if delivery.State != DeliveryAcked || delivery.AckedAt == nil {
		t.Fatalf("pull ack failed: %+v", delivery)
	}
	last := delivery.Attempts[len(delivery.Attempts)-1]
	if last.Channel != ChannelPull || !last.Success {
		t.Fatalf("ack attempt must be recorded as pull success: %+v", last)
	}

	if pending := mgr.RetryPending(); len(pending) != 0 {
		t.Fatalf("acked event must leave the backlog, got %d", len(pending))
	}

	if _, err := mgr.PullEvents("unknown-app"); err != ErrAppNotFound {
		t.Fatalf("err = %v, want ErrAppNotFound", err)
	}

	resp, err := http.Post(
		httptest.NewServer(NewServer(mgr)).URL+"/slo/apps/app-pull/events/"+status.Event.ID+"/ack",
		"application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("repeated HTTP ack status = %d", resp.StatusCode)
	}
	var reAck Delivery
	if err := json.NewDecoder(resp.Body).Decode(&reAck); err != nil {
		t.Fatal(err)
	}
	if reAck.State != DeliveryAcked {
		t.Fatalf("repeated ack must stay acked: %+v", reAck)
	}
}
