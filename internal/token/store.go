// Package token persists scoped tokens. The plaintext secret is returned
// once at creation and never stored; only its SHA-256 hash is kept.
package token

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"pkgrepo/internal/lock"
)

// Record is the persisted description of one token.
type Record struct {
	ID          string    `json:"id"`
	Hash        string    `json:"hash"`
	Purpose     string    `json:"purpose"`
	Actions     []string  `json:"actions"`
	Namespace   string    `json:"namespace"`
	PackageGlob string    `json:"package_glob,omitempty"`
	Description string    `json:"description,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	RevokedAt   time.Time `json:"revoked_at,omitempty"`
}

// Created bundles a new record with its one-time plaintext secret.
type Created struct {
	Record Record
	Secret string
}

// Store manages the JSON token database under dataDir.
type Store struct {
	dataDir  string
	dbPath   string
	lockPath string
}

// New prepares store paths and directories.
func New(dataDir string) (*Store, error) {
	dir := filepath.Join(dataDir, "tokens")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Store{
		dataDir:  dataDir,
		dbPath:   filepath.Join(dir, "tokens.json"),
		lockPath: filepath.Join(dir, "tokens.lock"),
	}, nil
}

func hashSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

func randomToken() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return "pkgrepo_" + hex.EncodeToString(raw), nil
}

func randomID() (string, error) {
	raw := make([]byte, 10)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return "tok_" + hex.EncodeToString(raw), nil
}

func (s *Store) readLocked() ([]Record, error) {
	data, err := os.ReadFile(s.dbPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var records []Record
	if err := json.Unmarshal(data, &records); err != nil {
		return nil, err
	}
	return records, nil
}

func (s *Store) writeLocked(records []Record) error {
	sort.Slice(records, func(i, j int) bool {
		return records[i].ID < records[j].ID
	})
	data, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.dbPath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.dbPath)
}

// Create generates a new scoped token. Actions must already be validated
// (caller derives them from purpose or explicit flags).
func (s *Store) Create(purpose string, actions []string, namespace, packageGlob, description string) (Created, error) {
	secret, err := randomToken()
	if err != nil {
		return Created{}, err
	}
	id, err := randomID()
	if err != nil {
		return Created{}, err
	}

	record := Record{
		ID:          id,
		Hash:        hashSecret(secret),
		Purpose:     purpose,
		Actions:     append([]string(nil), actions...),
		Namespace:   namespace,
		PackageGlob: packageGlob,
		Description: description,
		CreatedAt:   time.Now().UTC(),
	}

	unlock, err := lock.Acquire(s.lockPath)
	if err != nil {
		return Created{}, err
	}
	defer unlock.Release()

	records, err := s.readLocked()
	if err != nil {
		return Created{}, err
	}
	records = append(records, record)
	if err := s.writeLocked(records); err != nil {
		return Created{}, err
	}
	return Created{Record: record, Secret: secret}, nil
}

// Lookup authenticates a presented secret. Constant-time comparison keeps
// valid and invalid tokens on the same timing path. A nil record means the
// secret matches no active token; callers must treat that generically.
func (s *Store) Lookup(secret string) (*Record, error) {
	if secret == "" {
		return nil, nil
	}
	unlock, err := lock.Acquire(s.lockPath)
	if err != nil {
		return nil, err
	}
	defer unlock.Release()

	records, err := s.readLocked()
	if err != nil {
		return nil, err
	}
	want := hashSecret(secret)
	for i := range records {
		record := &records[i]
		if subtle.ConstantTimeCompare([]byte(record.Hash), []byte(want)) == 1 {
			if !record.RevokedAt.IsZero() {
				return nil, nil
			}
			copy := *record
			return &copy, nil
		}
	}
	return nil, nil
}

// Revoke marks a token id as revoked. It returns ErrNotFound when no such
// token exists so the CLI can report without revealing anything else.
func (s *Store) Revoke(id string) error {
	unlock, err := lock.Acquire(s.lockPath)
	if err != nil {
		return err
	}
	defer unlock.Release()

	records, err := s.readLocked()
	if err != nil {
		return err
	}
	for i := range records {
		if records[i].ID == id {
			if records[i].RevokedAt.IsZero() {
				records[i].RevokedAt = time.Now().UTC()
			}
			return s.writeLocked(records)
		}
	}
	return fmt.Errorf("token %q: %w", id, os.ErrNotExist)
}

// List returns all token records, secrets excluded by construction.
func (s *Store) List() ([]Record, error) {
	unlock, err := lock.Acquire(s.lockPath)
	if err != nil {
		return nil, err
	}
	defer unlock.Release()
	return s.readLocked()
}
