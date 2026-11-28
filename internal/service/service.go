// Package service implements the recovery-code business rules on top of the
// store and security packages.
package service

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"recovery-console/internal/security"
	"recovery-console/internal/store"
)

// DefaultCodesPerBatch is the number of recovery codes in every new batch.
const DefaultCodesPerBatch = 10

// Sentinel errors mapped to HTTP responses by the handler layer.
var (
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrNoActiveBatch      = errors.New("no active recovery-code batch")
	ErrCodeRejected       = errors.New("recovery code invalid or already used")
	ErrAdminAccessDenied  = errors.New("administrator cannot access recovery-code plaintext")
)

// BatchView is the metadata that may be shown to users and administrators.
type BatchView struct {
	BatchID   string     `json:"batch_id"`
	CreatedAt time.Time  `json:"created_at"`
	Total     int        `json:"total"`
	Remaining int        `json:"remaining"`
	Active    bool       `json:"active"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
}

// RotationResult is returned only to the owning user right after a rotation.
type RotationResult struct {
	View  BatchView
	Codes []string
}

// Service wires the store to the master key.
type Service struct {
	Store         *store.Store
	Key           security.MasterKey
	CodesPerBatch int
}

func (s *Service) codesPerBatch() int {
	if s.CodesPerBatch > 0 {
		return s.CodesPerBatch
	}
	return DefaultCodesPerBatch
}

// RotateAsAdmin regenerates a batch on behalf of another account and returns
// metadata only. The plaintext codes produced during rotation are discarded
// inside the service so the administrator never has access to them.
func (s *Service) RotateAsAdmin(username string) (*BatchView, error) {
	result, err := s.Rotate(username)
	if err != nil {
		return nil, err
	}
	for i := range result.Codes {
		result.Codes[i] = "" // drop plaintext before returning across the boundary
	}
	return &result.View, nil
}

// Authenticate verifies a username/password pair.
func (s *Service) Authenticate(username, password string) (*store.User, error) {
	var user *store.User
	s.Store.RLock(func(d *store.Data) {
		user = d.Users[username]
	})
	if user == nil {
		return nil, ErrInvalidCredentials
	}
	var rec security.PasswordRecord
	if err := json.Unmarshal(user.Password, &rec); err != nil {
		return nil, err
	}
	ok, err := security.VerifyPassword(rec, password)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrInvalidCredentials
	}
	return user, nil
}

// User returns a snapshot pointer to the named user.
func (s *Service) User(username string) (*store.User, error) {
	var user *store.User
	s.Store.RLock(func(d *store.Data) {
		user = d.Users[username]
	})
	if user == nil {
		return nil, store.ErrNotFound
	}
	return user, nil
}

// Rotate generates a fresh batch for username, revokes every previous batch
// and code, and returns the plaintext codes exactly once to the caller.
// Administrators calling on behalf of another user still receive only
// metadata: plaintext is stripped by DownloadPolicy at the HTTP layer, but
// the service never exposes codes through any admin-scoped method either.
func (s *Service) Rotate(username string) (*RotationResult, error) {
	codes := make([]string, s.codesPerBatch())
	hashes := make([]store.StoredCode, len(codes))
	for i := range codes {
		code, err := security.GenerateCode()
		if err != nil {
			return nil, err
		}
		codes[i] = code
		hashes[i] = store.StoredCode{Hash: s.Key.HashCode(code), Status: store.CodeUnused}
	}
	encrypted, err := s.Key.Encrypt([]byte(marshalCodes(codes)))
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	batchID, err := security.RandomToken(16)
	if err != nil {
		return nil, err
	}
	batch := &store.Batch{
		ID:             batchID,
		CreatedAt:      now,
		EncryptedCodes: encrypted,
		Codes:          hashes,
		Active:         true,
	}
	err = s.Store.Lock(func(d *store.Data) error {
		user := d.Users[username]
		if user == nil {
			return store.ErrNotFound
		}
		for _, old := range user.Batches {
			if old.Active {
				old.Active = false
				revoked := now
				old.RevokedAt = &revoked
				for i := range old.Codes {
					if old.Codes[i].Status == store.CodeUnused {
						old.Codes[i].Status = store.CodeRevoked
					}
				}
			}
		}
		user.Batches = append(user.Batches, batch)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &RotationResult{View: viewOf(batch), Codes: codes}, nil
}

// Redeem consumes a recovery code on behalf of username. A successful
// redemption flips the single matching code to "used" exactly once; any
// later attempt with the same code is rejected, as are revoked batches.
func (s *Service) Redeem(username, rawCode string) (*BatchView, error) {
	code := security.CanonicalizeCode(rawCode)
	hash := s.Key.HashCode(code)
	var view *BatchView
	err := s.Store.Lock(func(d *store.Data) error {
		user := d.Users[username]
		if user == nil {
			return ErrCodeRejected
		}
		batch := user.ActiveBatch()
		if batch == nil {
			return ErrNoActiveBatch
		}
		for i := range batch.Codes {
			c := &batch.Codes[i]
			if !security.EqualHash(c.Hash, hash) {
				continue
			}
			if c.Status != store.CodeUnused {
				return ErrCodeRejected
			}
			used := time.Now().UTC()
			c.Status = store.CodeUsed
			c.UsedAt = &used
			v := viewOf(batch)
			view = &v
			return nil
		}
		return ErrCodeRejected
	})
	if err != nil {
		return nil, err
	}
	return view, nil
}

// Metadata describes every batch of a user without revealing any code.
func (s *Service) Metadata(username string) ([]BatchView, error) {
	var views []BatchView
	s.Store.RLock(func(d *store.Data) {
		user := d.Users[username]
		if user == nil {
			return
		}
		views = make([]BatchView, 0, len(user.Batches))
		for _, b := range user.Batches {
			views = append(views, viewOf(b))
		}
	})
	if views == nil {
		return nil, store.ErrNotFound
	}
	return views, nil
}

// DownloadCodes decrypts the active batch for its owner only. The handler
// layer must additionally verify that the requester is the owner; an
// administrator can never reach this method for another user.
func (s *Service) DownloadCodes(username string) (codes []string, view *BatchView, err error) {
	var batch *store.Batch
	s.Store.RLock(func(d *store.Data) {
		if user := d.Users[username]; user != nil {
			batch = user.ActiveBatch()
		}
	})
	if batch == nil {
		return nil, nil, ErrNoActiveBatch
	}
	plain, err := s.Key.Decrypt(batch.EncryptedCodes)
	if err != nil {
		return nil, nil, fmt.Errorf("decrypt recovery codes: %w", err)
	}
	codes, err = unmarshalCodes(plain)
	if err != nil {
		return nil, nil, err
	}
	v := viewOf(batch)
	return codes, &v, nil
}

// UserSummary is an admin-directory entry without secrets.
type UserSummary struct {
	Username    string     `json:"username"`
	DisplayName string     `json:"display_name"`
	Admin       bool       `json:"admin"`
	ActiveBatch *BatchView `json:"active_batch,omitempty"`
}

// ListUsers returns directory summaries for the administration console.
func (s *Service) ListUsers() ([]UserSummary, error) {
	out := make([]UserSummary, 0)
	s.Store.RLock(func(d *store.Data) {
		for _, u := range d.Users {
			sum := UserSummary{
				Username:    u.Username,
				DisplayName: u.DisplayName,
				Admin:       u.Admin,
			}
			if b := u.ActiveBatch(); b != nil {
				v := viewOf(b)
				sum.ActiveBatch = &v
			}
			out = append(out, sum)
		}
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Username < out[j].Username })
	return out, nil
}

// CreateUser provisions a directory account with a hashed password.
func (s *Service) CreateUser(username, displayName, password string, admin bool) error {
	rec, err := security.HashPassword(password)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return s.Store.Lock(func(d *store.Data) error {
		if _, exists := d.Users[username]; exists {
			return fmt.Errorf("user %q already exists", username)
		}
		d.Users[username] = &store.User{
			Username:    username,
			DisplayName: displayName,
			Admin:       admin,
			Password:    raw,
			Batches:     nil,
			CreatedAt:   time.Now().UTC(),
		}
		return nil
	})
}

func viewOf(b *store.Batch) BatchView {
	return BatchView{
		BatchID:   b.ID,
		CreatedAt: b.CreatedAt,
		Total:     len(b.Codes),
		Remaining: b.Remaining(),
		Active:    b.Active,
		RevokedAt: b.RevokedAt,
	}
}

func marshalCodes(codes []string) string {
	raw, _ := json.Marshal(codes)
	return string(raw)
}

func unmarshalCodes(plain []byte) ([]string, error) {
	var codes []string
	if err := json.Unmarshal(plain, &codes); err != nil {
		return nil, err
	}
	return codes, nil
}
