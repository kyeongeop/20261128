package main

import (
	"context"
	"crypto/tls"
	"math/big"
	"testing"
	"time"
)

func TestValidatePair(t *testing.T) {
	certPEM, keyPEM := validPair(t, "good", 1)
	if _, err := validatePair(certPEM, keyPEM); err != nil {
		t.Fatalf("valid pair rejected: %v", err)
	}

	otherCert, _ := validPair(t, "other", 2)
	if _, err := validatePair(otherCert, keyPEM); err == nil {
		t.Fatal("mismatched cert/key pair accepted")
	}

	if _, err := validatePair([]byte("not pem"), keyPEM); err == nil {
		t.Fatal("garbage certificate accepted")
	}

	now := time.Now()
	expiredCert, expiredKey, _ := makeSelfSigned(t, "expired", 3,
		now.Add(-48*time.Hour), now.Add(-time.Hour))
	if _, err := validatePair(expiredCert, expiredKey); err == nil {
		t.Fatal("expired certificate accepted")
	}

	futureCert, futureKey, _ := makeSelfSigned(t, "future", 4,
		now.Add(time.Hour), now.Add(48*time.Hour))
	if _, err := validatePair(futureCert, futureKey); err == nil {
		t.Fatal("not-yet-valid certificate accepted")
	}
}

func TestInvalidFilesNeverReplaceValidState(t *testing.T) {
	dir := t.TempDir()
	goodCert, goodKey := validPair(t, "good", 1)
	certPath, keyPath := writePair(t, dir, goodCert, goodKey)

	r := NewReloader(certPath, keyPath)
	if err := r.Load(); err != nil {
		t.Fatalf("initial load: %v", err)
	}
	original := r.Current()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Watch(ctx, 10*time.Millisecond)

	badCert, _ := validPair(t, "bad", 2)
	cases := []struct {
		name      string
		cert, key []byte
	}{
		{"garbage cert", []byte("junk"), goodKey},
		{"garbage key", goodCert, []byte("junk")},
		{"mismatched pair", badCert, goodKey},
		{"empty files", nil, nil},
	}
	for _, tc := range cases {
		writePair(t, dir, tc.cert, tc.key)
		time.Sleep(100 * time.Millisecond)
		if got := r.Current(); got != original {
			t.Fatalf("%s: invalid files replaced active certificate", tc.name)
		}
	}

	newCert, newKey := validPair(t, "new", 9)
	writePair(t, dir, newCert, newKey)
	waitForSerial(t, r, big.NewInt(9), 2*time.Second)
}

func waitForSerial(t *testing.T, r *Reloader, want *big.Int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cur := r.Current(); cur != nil && cur.Leaf.SerialNumber.Cmp(want) == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("certificate with serial %s not active within %s", want, timeout)
}

func dialAndHandshake(addr string) (tls.ConnectionState, error) {
	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer conn.Close()
	return conn.ConnectionState(), nil
}
