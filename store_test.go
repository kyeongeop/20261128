package main

import (
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func newTestStore(t *testing.T, now time.Time) (*FileStore, func() time.Time) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tokens.json")
	store, err := NewFileStore(path)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	current := now
	store.now = func() time.Time { return current }
	advance := func() time.Time {
		current = current.Add(time.Second)
		return current
	}
	return store, advance
}

func testClaims(id string, exp time.Time) Claims {
	issued := exp.Add(-time.Minute)
	return Claims{
		ID:        id,
		FileName:  "deck.pptx",
		Version:   2,
		User:      "bob@example.com",
		Purpose:   PurposeThumbnail,
		IssuedAt:  issued.Unix(),
		ExpiresAt: exp.Unix(),
	}
}

func TestStoreIssueAndRedeemOnce(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	store, advance := newTestStore(t, now)
	claims := testClaims("jti-once", now.Add(time.Minute))

	if err := store.Issue(claims); err != nil {
		t.Fatalf("Issue: %v", err)
	}
	advance()

	rec, err := store.Redeem(claims)
	if err != nil {
		t.Fatalf("first Redeem: %v", err)
	}
	if rec == nil || !rec.Used || rec.UsedAt == 0 {
		t.Fatalf("record not marked used: %+v", rec)
	}

	if _, err := store.Redeem(claims); !errors.Is(err, ErrTokenReplayed) {
		t.Fatalf("second Redeem: got %v, want ErrTokenReplayed", err)
	}
	if !store.Used(claims.ID) {
		t.Fatal("Used() should report the token as consumed")
	}
}

func TestStoreRedeemUnknownAndExpired(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	store, advance := newTestStore(t, now)

	if _, err := store.Redeem(testClaims("missing", now.Add(time.Minute))); !errors.Is(err, ErrTokenNotFound) {
		t.Fatalf("unknown token: got %v, want ErrTokenNotFound", err)
	}

	expiry := now.Add(10 * time.Second)
	claims := testClaims("jti-exp", expiry)
	if err := store.Issue(claims); err != nil {
		t.Fatalf("Issue: %v", err)
	}
	for current := now.Add(time.Second); !current.After(expiry); current = advance() {
	}
	if _, err := store.Redeem(claims); !errors.Is(err, ErrExpiredToken) {
		t.Fatalf("expired token: got %v, want ErrExpiredToken", err)
	}
	if !store.Used(claims.ID) {
		t.Fatal("expired token should be marked used so it can never be redeemed")
	}
}

func TestStoreDistinctTokensRedeemIndependently(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	store, advance := newTestStore(t, now)

	const n = 12
	all := make([]Claims, n)
	for i := range all {
		all[i] = testClaims(idForIndex(i), now.Add(time.Minute))
		if err := store.Issue(all[i]); err != nil {
			t.Fatalf("Issue %d: %v", i, err)
		}
	}
	advance()
	for i, claims := range all {
		if _, err := store.Redeem(claims); err != nil {
			t.Fatalf("token %d should still redeem: %v", i, err)
		}
	}
	if store.Count() != n {
		t.Fatalf("Count = %d, want %d", store.Count(), n)
	}
}

func TestStoreConcurrentRedeemHasSingleWinner(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	store, _ := newTestStore(t, now)
	claims := testClaims("jti-race", now.Add(time.Minute))
	if err := store.Issue(claims); err != nil {
		t.Fatalf("Issue: %v", err)
	}

	const workers = 32
	var wg sync.WaitGroup
	var winners, replays int32
	var mu sync.Mutex
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := store.Redeem(claims)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				winners++
			case errors.Is(err, ErrTokenReplayed):
				replays++
			}
		}()
	}
	close(start)
	wg.Wait()

	if winners != 1 || replays != workers-1 {
		t.Fatalf("winners = %d, replays = %d; want 1 and %d", winners, replays, workers-1)
	}
}

func TestStorePersistsUsedStateAcrossRestart(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	path := filepath.Join(t.TempDir(), "tokens.json")

	first, err := NewFileStore(path)
	if err != nil {
		t.Fatalf("first NewFileStore: %v", err)
	}
	first.now = func() time.Time { return now }
	claims := testClaims("jti-restart", now.Add(time.Minute))
	if err := first.Issue(claims); err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if _, err := first.Redeem(claims); err != nil {
		t.Fatalf("Redeem: %v", err)
	}

	second, err := NewFileStore(path)
	if err != nil {
		t.Fatalf("second NewFileStore: %v", err)
	}
	second.now = func() time.Time { return now.Add(time.Second) }
	if _, err := second.Redeem(claims); !errors.Is(err, ErrTokenReplayed) {
		t.Fatalf("after restart: got %v, want ErrTokenReplayed", err)
	}
}

func idForIndex(i int) string {
	return "jti-thumb-" + string(rune('a'+i))
}
