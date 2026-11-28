package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

var (
	ErrTokenNotFound = errors.New("preview token is not registered")
	ErrTokenReplayed = errors.New("preview token has already been used")
)

// record is the persisted state of one issued token. Once Used is true the
// token can never be redeemed again, even across process restarts.
type record struct {
	Claims    Claims `json:"claims"`
	Used      bool   `json:"used"`
	UsedAt    int64  `json:"used_at,omitempty"`
	IssuedAt  int64  `json:"issued_at"`
	ExpiresAt int64  `json:"expires_at"`
}

type snapshot struct {
	Records map[string]*record `json:"records"`
}

// FileStore keeps every token record in one JSON file. Writes are atomic
// (temp file + os.Rename) and a mutex serializes redemption so concurrent
// requests with the same token have exactly one winner.
type FileStore struct {
	mu   sync.Mutex
	path string
	data snapshot
	now  func() time.Time
}

func NewFileStore(path string) (*FileStore, error) {
	store := &FileStore{
		path: path,
		data: snapshot{Records: map[string]*record{}},
		now:  time.Now,
	}
	raw, err := os.ReadFile(path)
	switch {
	case err == nil:
		if err := json.Unmarshal(raw, &store.data); err != nil {
			return nil, fmt.Errorf("load token store %s: %w", path, err)
		}
		if store.data.Records == nil {
			store.data.Records = map[string]*record{}
		}
	case errors.Is(err, os.ErrNotExist):
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, fmt.Errorf("create token store dir: %w", err)
		}
		if err := store.persistLocked(); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("read token store %s: %w", path, err)
	}
	return store, nil
}

func (s *FileStore) persistLocked() error {
	raw, err := json.MarshalIndent(&s.data, "", "  ")
	if err != nil {
		return fmt.Errorf("encode token store: %w", err)
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("write token store: %w", err)
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return fmt.Errorf("commit token store: %w", err)
	}
	return nil
}

// Issue registers a freshly signed token so its single use can be tracked.
func (s *FileStore) Issue(claims Claims) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.data.Records[claims.ID]; exists {
		return fmt.Errorf("token id %s already registered", claims.ID)
	}
	now := s.now().Unix()
	s.data.Records[claims.ID] = &record{
		Claims:    claims,
		IssuedAt:  now,
		ExpiresAt: claims.ExpiresAt,
	}
	return s.persistLocked()
}

// Redeem atomically validates and consumes a token. A second presentation of
// the same token fails with ErrTokenReplayed. Distinct tokens (distinct jti),
// such as the tokens minted for each thumbnail on a page, redeem
// independently and are therefore never mistaken for replays.
func (s *FileStore) Redeem(claims Claims) (*record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.data.Records[claims.ID]
	if !ok {
		return nil, ErrTokenNotFound
	}
	if rec.Used {
		return nil, ErrTokenReplayed
	}
	if s.now().Unix() >= rec.ExpiresAt {
		rec.Used = true
		rec.UsedAt = s.now().Unix()
		_ = s.persistLocked()
		return nil, ErrExpiredToken
	}
	rec.Used = true
	rec.UsedAt = s.now().Unix()
	if err := s.persistLocked(); err != nil {
		return nil, err
	}
	return rec, nil
}

// Count reports how many records are currently tracked, used or not.
func (s *FileStore) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.data.Records)
}

// Used reports whether a token ID has already been consumed.
func (s *FileStore) Used(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.data.Records[id]
	return ok && rec.Used
}
