package web

import (
	"sync"
	"time"

	"recovery-console/internal/security"
)

// Session is an authenticated browser/API session.
type Session struct {
	Token     string
	Username  string
	Admin     bool
	ExpiresAt time.Time
}

// SessionStore is an in-memory, mutex-protected session table. Sessions live
// only inside the single server process, as required by the deployment model.
type SessionStore struct {
	mu       sync.RWMutex
	sessions map[string]Session
	ttl      time.Duration
}

// NewSessionStore creates a store whose sessions live for ttl.
func NewSessionStore(ttl time.Duration) *SessionStore {
	return &SessionStore{sessions: map[string]Session{}, ttl: ttl}
}

// Create issues a new session token.
func (s *SessionStore) Create(username string, admin bool) (Session, error) {
	token, err := security.RandomToken(32)
	if err != nil {
		return Session{}, err
	}
	sess := Session{
		Token:     token,
		Username:  username,
		Admin:     admin,
		ExpiresAt: time.Now().Add(s.ttl),
	}
	s.mu.Lock()
	s.sessions[token] = sess
	s.mu.Unlock()
	return sess, nil
}

// Get returns a non-expired session or false.
func (s *SessionStore) Get(token string) (Session, bool) {
	if token == "" {
		return Session{}, false
	}
	s.mu.RLock()
	sess, ok := s.sessions[token]
	s.mu.RUnlock()
	if !ok || time.Now().After(sess.ExpiresAt) {
		if ok {
			s.Delete(token)
		}
		return Session{}, false
	}
	return sess, true
}

// Delete removes a session (logout or expiry).
func (s *SessionStore) Delete(token string) {
	s.mu.Lock()
	delete(s.sessions, token)
	s.mu.Unlock()
}
