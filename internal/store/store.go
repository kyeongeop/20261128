// Package store holds the on-disk and in-memory state of the recovery-code
// console. Plaintext recovery codes are never stored here: only HMAC hashes
// and an AES-GCM encrypted blob that the owner can download.
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// CodeStatus enumerates the lifecycle of a single recovery code.
type CodeStatus string

const (
	CodeUnused  CodeStatus = "unused"
	CodeUsed    CodeStatus = "used"
	CodeRevoked CodeStatus = "revoked" // invalidated by a later rotation
)

// StoredCode is one code within a batch. The cleartext value is absent.
type StoredCode struct {
	Hash   string     `json:"hash"`
	Status CodeStatus `json:"status"`
	UsedAt *time.Time `json:"used_at,omitempty"`
}

// Batch is one generation of recovery codes. At most one batch per user is
// active; older batches are retained with every code marked revoked.
type Batch struct {
	ID             string       `json:"id"`
	CreatedAt      time.Time    `json:"created_at"`
	EncryptedCodes string       `json:"encrypted_codes"`
	Codes          []StoredCode `json:"codes"`
	Active         bool         `json:"active"`
	RevokedAt      *time.Time   `json:"revoked_at,omitempty"`
}

// Remaining counts the still-usable codes in the batch.
func (b *Batch) Remaining() int {
	n := 0
	for _, c := range b.Codes {
		if c.Status == CodeUnused {
			n++
		}
	}
	return n
}

// User is an account in the identity directory.
type User struct {
	Username    string          `json:"username"`
	DisplayName string          `json:"display_name"`
	Admin       bool            `json:"admin"`
	Password    json.RawMessage `json:"password"`
	Batches     []*Batch        `json:"batches"`
	CreatedAt   time.Time       `json:"created_at"`
}

// ActiveBatch returns the user's current batch or nil.
func (u *User) ActiveBatch() *Batch {
	for i := len(u.Batches) - 1; i >= 0; i-- {
		if u.Batches[i].Active {
			return u.Batches[i]
		}
	}
	return nil
}

// Data is the full document persisted to disk.
type Data struct {
	Version int              `json:"version"`
	Users   map[string]*User `json:"users"`
}

// Store serializes all access to Data and persists every mutation as an
// atomic JSON file replacement.
type Store struct {
	mu   sync.RWMutex
	path string
	data *Data
}

// ErrNotFound is returned when a user or batch does not exist.
var ErrNotFound = errors.New("not found")

// Open loads the data file, creating an empty document if it is absent.
func Open(path string) (*Store, error) {
	s := &Store{path: path, data: &Data{Version: 1, Users: map[string]*User{}}}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return s, s.persistLocked()
		}
		return nil, err
	}
	if err := json.Unmarshal(raw, s.data); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if s.data.Users == nil {
		s.data.Users = map[string]*User{}
	}
	return s, nil
}

// RLock runs fn with a read lock. The data must not be modified inside fn.
func (s *Store) RLock(fn func(*Data)) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	fn(s.data)
}

// Lock runs fn with a write lock and persists the document when fn succeeds.
func (s *Store) Lock(fn func(*Data) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	candidate, err := cloneData(s.data)
	if err != nil {
		return err
	}
	if err := fn(candidate); err != nil {
		return err
	}
	s.data = candidate
	return s.persistLocked()
}

// cloneData returns a deep enough copy of d for transactional mutations:
// users, batches and codes are new objects, while time.Time values are
// value types and json.RawMessage slices are never mutated in place.
func cloneData(d *Data) (*Data, error) {
	raw, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	var copy Data
	if err := json.Unmarshal(raw, &copy); err != nil {
		return nil, err
	}
	return &copy, nil
}

// persistLocked writes the document atomically (temp file + rename) with
// restrictive permissions. Caller must hold the write lock.
func (s *Store) persistLocked() error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".recovery-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, s.path)
}
