package gateway

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func waitEvent(t *testing.T, ch <-chan BackendMessage) BackendMessage {
	t.Helper()
	select {
	case msg := <-ch:
		return msg
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for backend notification")
		return BackendMessage{}
	}
}

func TestBackend_RevocationPurgesSessionsAndNotifiesOnce(t *testing.T) {
	pki, err := newTestPKI()
	if err != nil {
		t.Fatalf("pki: %v", err)
	}
	cert, err := pki.newClientCert(5001, "svc-e", []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	if err != nil {
		t.Fatalf("cert: %v", err)
	}
	serial := cert.SerialNumber.Text(16)

	backend, err := NewBackend()
	if err != nil {
		t.Fatalf("backend: %v", err)
	}
	defer backend.Close()

	// Simulate three live sessions established with this certificate.
	registry := backend.Registry()
	registry.Add(serial, "session-1")
	registry.Add(serial, "session-2")
	registry.Add(serial, "session-3")
	if registry.ActiveSessions(serial) != 3 {
		t.Fatalf("seed sessions = %d, want 3", registry.ActiveSessions(serial))
	}

	gw := NewGateway(&tls.Config{}, TCPNotifier{Address: backend.ControlAddress()})

	record, err := gw.RevokeCertificate(cert, nil, "operator block")
	if err != nil {
		t.Fatalf("revoke: %v", err)
	}
	msg := waitEvent(t, backend.Events)
	if msg.Type != "revoke" || msg.Serial != serial {
		t.Fatalf("unexpected notification: %+v", msg)
	}
	if len(msg.Purposes) != 1 || msg.Purposes[0] != PurposeClientAuth {
		t.Fatalf("notification purposes = %v", msg.Purposes)
	}
	if msg.Reason != "operator block" {
		t.Fatalf("notification reason = %q", msg.Reason)
	}
	if record.Subject.String() == "" || msg.Subject != record.Subject.String() {
		t.Fatalf("notification subject = %q, want %q", msg.Subject, record.Subject.String())
	}

	if registry.ActiveSessions(serial) != 0 {
		t.Fatalf("sessions after revoke = %d, want 0", registry.ActiveSessions(serial))
	}

	// Repeated revocation is idempotent end to end: no second notification.
	if _, err := gw.RevokeCertificate(cert, nil, "again"); err != nil {
		t.Fatalf("second revoke: %v", err)
	}
	select {
	case msg := <-backend.Events:
		t.Fatalf("idempotent re-revoke must not renotify, got %+v", msg)
	case <-time.After(100 * time.Millisecond):
	}

	// Un-revocation notifies but does not recreate sessions.
	if err := gw.Unrevoke(serial); err != nil {
		t.Fatalf("unrevoke: %v", err)
	}
	unrevokeMsg := waitEvent(t, backend.Events)
	if unrevokeMsg.Type != "unrevoke" || unrevokeMsg.Serial != serial {
		t.Fatalf("unexpected unrevoke notification: %+v", unrevokeMsg)
	}
	if registry.ActiveSessions(serial) != 0 {
		t.Fatal("unrevoke must not resurrect purged sessions")
	}
}

func TestBackend_RevocationSurvivesUnreachableNotifier(t *testing.T) {
	pki, err := newTestPKI()
	if err != nil {
		t.Fatalf("pki: %v", err)
	}
	cert, err := pki.newClientCert(6001, "svc-f", []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	if err != nil {
		t.Fatalf("cert: %v", err)
	}

	// Nothing listens on this port; the dial must fail but the revocation
	// must remain effective at the gateway.
	gw := NewGateway(&tls.Config{}, TCPNotifier{Address: "127.0.0.1:1", DialTimeout: 200 * time.Millisecond})
	if _, err := gw.RevokeCertificate(cert, nil, ""); err == nil {
		t.Fatal("expected notification error against an unreachable backend")
	}

	if gw.Store().Len() != 1 {
		t.Fatalf("revocation must persist despite notify failure, len = %d", gw.Store().Len())
	}
	err = gw.checkPeer(fakeConnectionState(cert))
	if !errors.Is(err, ErrCertificateRevoked) {
		t.Fatalf("handshake check after failed notify = %v, want revocation", err)
	}
}

func TestBackend_SessionRegistryRevokeIsIdempotent(t *testing.T) {
	registry := NewSessionRegistry()
	registry.Add("s1", "a")
	registry.Add("s1", "b")
	if removed := registry.Revoke("s1"); removed != 2 {
		t.Fatalf("first purge removed %d, want 2", removed)
	}
	if removed := registry.Revoke("s1"); removed != 0 {
		t.Fatalf("second purge removed %d, want 0 (idempotent)", removed)
	}
	if removed := registry.Revoke("unknown"); removed != 0 {
		t.Fatalf("unknown serial purge removed %d, want 0", removed)
	}
}

func TestBackend_ControlProtocolRoundTrip(t *testing.T) {
	backend, err := NewBackend()
	if err != nil {
		t.Fatalf("backend: %v", err)
	}
	defer backend.Close()

	notifier := TCPNotifier{Address: backend.ControlAddress()}
	err = notifier.Notify(BackendMessage{
		Type:     "revoke",
		Serial:   "abcd",
		Subject:  "CN=svc-g",
		Purposes: []Purpose{PurposeAny},
		At:       time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("notify: %v", err)
	}
	msg := waitEvent(t, backend.Events)
	if msg.Serial != "abcd" || msg.Purposes[0] != PurposeAny {
		t.Fatalf("round trip mismatch: %+v", msg)
	}
}

type recordingNotifier struct {
	mu       sync.Mutex
	messages []BackendMessage
	fail     bool
}

func (r *recordingNotifier) Notify(msg BackendMessage) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.messages = append(r.messages, msg)
	if r.fail {
		return errors.New("notifier unavailable")
	}
	return nil
}

func (r *recordingNotifier) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.messages)
}

func TestGateway_MultiNotifierFansOutAndReRevokeNotifiesOnce(t *testing.T) {
	pki, err := newTestPKI()
	if err != nil {
		t.Fatalf("pki: %v", err)
	}
	cert, err := pki.newClientCert(8001, "svc-h", []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	if err != nil {
		t.Fatalf("cert: %v", err)
	}
	first := &recordingNotifier{}
	second := &recordingNotifier{}
	gw := NewGateway(&tls.Config{}, MultiNotifier{Notifiers: []Notifier{first, second}})

	if _, err := gw.RevokeCertificate(cert, nil, ""); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if first.count() != 1 || second.count() != 1 {
		t.Fatalf("fan-out counts = %d/%d, want 1/1", first.count(), second.count())
	}
	if _, err := gw.RevokeCertificate(cert, nil, ""); err != nil {
		t.Fatalf("idempotent re-revoke: %v", err)
	}
	if first.count() != 1 || second.count() != 1 {
		t.Fatalf("re-revoke counts = %d/%d, must stay 1/1", first.count(), second.count())
	}

	// One failing notifier must not suppress the other.
	good := &recordingNotifier{}
	bad := &recordingNotifier{fail: true}
	gw2 := NewGateway(&tls.Config{}, MultiNotifier{Notifiers: []Notifier{bad, good}})
	_, err = gw2.RevokeCertificate(cert, nil, "")
	if err == nil {
		t.Fatal("expected joined notifier error")
	}
	if good.count() != 1 || bad.count() != 1 {
		t.Fatalf("fan-out on failure counts = %d/%d, want 1/1", bad.count(), good.count())
	}
}

func TestGateway_ConcurrentRevokesNotifyOnce(t *testing.T) {
	pki, err := newTestPKI()
	if err != nil {
		t.Fatalf("pki: %v", err)
	}
	cert, err := pki.newClientCert(9001, "svc-i", []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	if err != nil {
		t.Fatalf("cert: %v", err)
	}
	rec := &recordingNotifier{}
	gw := NewGateway(&tls.Config{}, rec)

	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = gw.RevokeCertificate(cert, nil, "race")
		}()
	}
	wg.Wait()

	if gw.Store().Len() != 1 {
		t.Fatalf("store len = %d, want 1", gw.Store().Len())
	}
	if rec.count() != 1 {
		t.Fatalf("backend notifications = %d, want exactly 1 under concurrent revoke", rec.count())
	}
}

func TestGateway_ConcurrentUnrevokesSucceedOnce(t *testing.T) {
	pki, err := newTestPKI()
	if err != nil {
		t.Fatalf("pki: %v", err)
	}
	cert, err := pki.newClientCert(9002, "svc-j", []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	if err != nil {
		t.Fatalf("cert: %v", err)
	}
	rec := &recordingNotifier{}
	gw := NewGateway(&tls.Config{}, rec)
	serial := cert.SerialNumber.Text(16)
	if _, err := gw.RevokeCertificate(cert, nil, ""); err != nil {
		t.Fatalf("revoke: %v", err)
	}

	var (
		wg       sync.WaitGroup
		success  atomic.Int64
		unknowns atomic.Int64
	)
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := gw.Unrevoke(serial)
			switch {
			case err == nil:
				success.Add(1)
			case errors.Is(err, ErrUnknownSerial):
				unknowns.Add(1)
			}
		}()
	}
	wg.Wait()

	if success.Load() != 1 || unknowns.Load() != 49 {
		t.Fatalf("unrevoke results = %d success, %d unknown, want 1/49", success.Load(), unknowns.Load())
	}
	if gw.Store().Len() != 0 {
		t.Fatalf("store len = %d, want 0", gw.Store().Len())
	}
	notifications := 0
	for _, msg := range rec.messages {
		if msg.Type == "unrevoke" {
			notifications++
		}
	}
	if notifications != 1 {
		t.Fatalf("unrevoke notifications = %d, want 1", notifications)
	}
}
