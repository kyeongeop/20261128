package main

import (
	"context"
	"crypto/tls"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"
)

// TestHotReloadUnderHandshakePressure rotates the certificate while clients
// handshake continuously. Requirements under test:
//   - a connection opened before the rotation still completes afterwards;
//   - new connections use the new certificate once it is active;
//   - invalid files written mid-test never break handshakes or replace state.
func TestHotReloadUnderHandshakePressure(t *testing.T) {
	dir := t.TempDir()
	certA, keyA := validPair(t, "cert-a", 1)
	certPath, keyPath := writePair(t, dir, certA, keyA)

	r := NewReloader(certPath, keyPath)
	if err := r.Load(); err != nil {
		t.Fatalf("initial load: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Watch(ctx, 10*time.Millisecond)

	tlsCfg := &tls.Config{GetCertificate: r.GetCertificate}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serve(tls.Server(conn, tlsCfg))
		}
	}()
	addr := ln.Addr().String()

	// Long-lived connection opened before the rotation.
	oldConn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("dial old connection: %v", err)
	}
	defer oldConn.Close()
	if got := leafSerial(oldConn.ConnectionState()); got.Cmp(big.NewInt(1)) != 0 {
		t.Fatalf("old connection saw serial %v, want 1", got)
	}

	// Handshake pressure: workers dial in a tight loop until stopped.
	stop := make(chan struct{})
	var wg sync.WaitGroup
	errCh := make(chan error, 128)
	var sawMu sync.Mutex
	saw := map[string]int{}
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				state, err := dialAndHandshake(addr)
				if err != nil {
					select {
					case errCh <- err:
					default:
					}
					continue
				}
				sawMu.Lock()
				saw[leafSerial(state).String()]++
				sawMu.Unlock()
			}
		}()
	}

	// Phase 1: write a mismatched pair; state must not change.
	certB, keyB := validPair(t, "cert-b", 2)
	writePair(t, dir, certB, keyA)
	time.Sleep(150 * time.Millisecond)
	if got := r.Current().Leaf.SerialNumber; got.Cmp(big.NewInt(1)) != 0 {
		t.Fatalf("invalid pair replaced state: serial now %v", got)
	}

	// Phase 2: install the valid new pair and wait for the atomic swap.
	writePair(t, dir, certB, keyB)
	waitForSerial(t, r, big.NewInt(2), 2*time.Second)

	// New connections must present the new certificate.
	deadline := time.Now().Add(2 * time.Second)
	for {
		state, err := dialAndHandshake(addr)
		if err != nil {
			t.Fatalf("handshake after rotation: %v", err)
		}
		if leafSerial(state).Cmp(big.NewInt(2)) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("new connections still see serial %v, want 2", leafSerial(state))
		}
		time.Sleep(10 * time.Millisecond)
	}

	// The pre-rotation connection must still be usable.
	if err := oldConn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	msg := []byte("still alive")
	if _, err := oldConn.Write(msg); err != nil {
		t.Fatalf("write on old connection: %v", err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(oldConn, buf); err != nil {
		t.Fatalf("read on old connection: %v", err)
	}
	if string(buf) != string(msg) {
		t.Fatalf("old connection echo = %q, want %q", buf, msg)
	}

	close(stop)
	wg.Wait()

	select {
	case err := <-errCh:
		t.Fatalf("handshake error under load: %v", err)
	default:
	}
	sawMu.Lock()
	defer sawMu.Unlock()
	for serial := range saw {
		if serial != "1" && serial != "2" {
			t.Fatalf("unexpected certificate serial %s served", serial)
		}
	}
	if saw["2"] == 0 {
		t.Fatal("no handshake observed the rotated certificate")
	}
	t.Logf("handshakes per certificate: %v", saw)
}

func leafSerial(state tls.ConnectionState) *big.Int {
	if len(state.PeerCertificates) == 0 {
		return big.NewInt(-1)
	}
	return state.PeerCertificates[0].SerialNumber
}
