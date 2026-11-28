package slo

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestStoreDuplicateAppAndMissingEventBranches(t *testing.T) {
	store := NewMemoryStore()
	app := AppConfig{ID: "app-x", Secret: []byte("k")}
	if err := store.CreateApp(app); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateApp(app); !errors.Is(err, ErrAppExists) {
		t.Fatalf("duplicate app err = %v, want ErrAppExists", err)
	}

	store.RegisterSession("sess-1", "user-1", []string{"app-x"})
	if userID, ok := store.SessionUser("sess-1"); !ok || userID != "user-1" {
		t.Fatalf("SessionUser = %q %v", userID, ok)
	}

	evt := LogoutEvent{ID: "evt-x", SessionID: "sess-1", UserID: "user-1", IssuedAt: time.Now()}
	if !store.CreateEvent(evt) {
		t.Fatal("first CreateEvent must succeed")
	}
	if store.CreateEvent(evt) {
		t.Fatal("duplicate CreateEvent must return false")
	}
	if _, ok := store.CreateDelivery("evt-x", "app-x"); !ok {
		t.Fatal("first CreateDelivery must succeed")
	}
	if _, ok := store.CreateDelivery("evt-x", "app-x"); ok {
		t.Fatal("duplicate CreateDelivery must return false")
	}
	if _, ok := store.CreateDelivery("missing-event", "app-x"); ok {
		t.Fatal("delivery for unknown event must fail")
	}
	if _, ok := store.GetDelivery("evt-x", "ghost"); ok {
		t.Fatal("GetDelivery for unknown app must fail")
	}
	if _, ok := store.MarkAcked("missing-event", "app-x", time.Now()); ok {
		t.Fatal("MarkAcked for unknown event must fail")
	}
	if store.ListEventDeliveries("missing-event") != nil {
		t.Fatal("ListEventDeliveries for unknown event must be nil")
	}

	mgr := NewManager(store, ManagerConfig{Issuer: "idp"})
	if _, err := mgr.EventStatus("missing-event"); !errors.Is(err, ErrEventNotFound) {
		t.Fatalf("EventStatus err = %v, want ErrEventNotFound", err)
	}
}

func TestVerifyTokenRejectsBadAlgorithm(t *testing.T) {
	secret := []byte("k")
	token, _ := SignToken(sampleClaims(), secret)
	parts := strings.Split(token, ".")
	badAlg := encodeSegment([]byte(`{"alg":"none","typ":"slo-jwt"}`)) + "." + parts[1] + "." + parts[2]

	if _, err := VerifyToken(badAlg, secret, "app-1", time.Unix(1_700_000_100, 0), time.Minute); !errors.Is(err, ErrUnsupportedAlg) {
		t.Fatalf("err = %v, want ErrUnsupportedAlg", err)
	}

	garbagePayload := parts[0] + "." + encodeSegment([]byte("{not-json")) + "." + parts[2]
	if _, err := VerifyToken(garbagePayload, secret, "app-1", time.Unix(1_700_000_100, 0), time.Minute); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("err = %v, want ErrBadSignature", err)
	}

	garbageHeader := encodeSegment([]byte("{not-json")) + "." + parts[1] + "." + parts[2]
	if _, err := VerifyToken(garbageHeader, secret, "app-1", time.Unix(1_700_000_100, 0), time.Minute); !errors.Is(err, ErrMalformedToken) {
		t.Fatalf("err = %v, want ErrMalformedToken", err)
	}
}

func TestRunRetryLoopStopsOnContextCancel(t *testing.T) {
	mgr := newTestManager(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		mgr.RunRetryLoop(ctx, 5*time.Millisecond)
		close(done)
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("RunRetryLoop did not stop after context cancel")
	}

	ctx2, cancel2 := context.WithCancel(context.Background())
	cancel2()
	mgr.RunRetryLoop(ctx2, 0)
}

func TestNewManagerAppliesDefaults(t *testing.T) {
	mgr := NewManager(NewMemoryStore(), ManagerConfig{})
	if mgr.cfg.HTTPTimeout != defaultHTTPTimeout {
		t.Fatalf("default timeout = %v", mgr.cfg.HTTPTimeout)
	}
	if mgr.cfg.MaxAttempts != defaultMaxAttempts {
		t.Fatalf("default max attempts = %d", mgr.cfg.MaxAttempts)
	}
	if mgr.client == nil || mgr.cfg.Now == nil {
		t.Fatal("defaults must initialize client and clock")
	}
}
