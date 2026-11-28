package session

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// ErrNotFound is returned when a session does not exist.
var ErrNotFound = errors.New("session not found")

// Store is a file-backed, in-memory session repository. All mutations are
// persisted atomically to a JSON file inside the repository data directory.
type Store struct {
	mu       sync.RWMutex
	path     string
	sessions map[string]Session
}

// OpenStore loads (or initializes) the session store at dir/sessions.json.
func OpenStore(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	s := &Store{path: filepath.Join(dir, "sessions.json"), sessions: map[string]Session{}}
	data, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if len(data) > 0 {
		if err := json.Unmarshal(data, &s.sessions); err != nil {
			return nil, fmt.Errorf("load sessions: %w", err)
		}
	}
	return s, nil
}

func (s *Store) persistLocked() error {
	data, err := json.MarshalIndent(s.sessions, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// Create inserts a new session.
func (s *Store) Create(sess Session) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions[sess.ID] = sess
	return s.persistLocked()
}

// Get returns a session by ID.
func (s *Store) Get(id string) (Session, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sess, ok := s.sessions[id]
	if !ok {
		return Session{}, ErrNotFound
	}
	return sess, nil
}

// Update applies fn to the session and persists the result.
func (s *Store) Update(id string, fn func(*Session)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[id]
	if !ok {
		return ErrNotFound
	}
	fn(&sess)
	s.sessions[id] = sess
	return s.persistLocked()
}

// ActiveByRefreshHash finds the active session owning the given refresh
// token hash.
func (s *Store) ActiveByRefreshHash(hash string) (Session, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, sess := range s.sessions {
		if sess.RefreshTokenHash == hash && sess.Status == StatusActive {
			return sess, nil
		}
	}
	return Session{}, ErrNotFound
}

// Match returns all active sessions matching the filter, ordered by
// creation time.
func (s *Store) Match(f TerminationFilter) []Session {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []Session
	now := time.Now()
	for _, sess := range s.sessions {
		if sess.Status != StatusActive || sess.ExpiresAt.Before(now) {
			continue
		}
		if f.Matches(sess) {
			out = append(out, sess)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

// TerminateMany marks the given sessions terminated and returns the
// sessions that were actually transitioned.
func (s *Store) TerminateMany(ids []string, jobID string, at time.Time) []Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	var terminated []Session
	for _, id := range ids {
		sess, ok := s.sessions[id]
		if !ok || sess.Status != StatusActive {
			continue
		}
		sess.Status = StatusTerminated
		sess.TerminatedAt = &at
		sess.TerminationJobID = jobID
		s.sessions[id] = sess
		terminated = append(terminated, sess)
	}
	if len(terminated) > 0 {
		_ = s.persistLocked()
	}
	return terminated
}
