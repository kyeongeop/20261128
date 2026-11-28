package slo

import (
	"sync"
	"time"
)

type SessionState string

const (
	SessionActive    SessionState = "active"
	SessionLoggedOut SessionState = "logged_out"
)

type AppSession struct {
	UserID    string
	SID       string
	State     SessionState
	UpdatedAt time.Time
}

type AppStore struct {
	mu        sync.Mutex
	appID     string
	secret    []byte
	sessions  map[string]*AppSession
	processed map[string]time.Time
}

func NewAppStore(appID string, secret []byte) *AppStore {
	return &AppStore{
		appID:     appID,
		secret:    append([]byte(nil), secret...),
		sessions:  make(map[string]*AppSession),
		processed: make(map[string]time.Time),
	}
}

func (s *AppStore) PutSession(userID, sid string, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions[sid] = &AppSession{UserID: userID, SID: sid, State: SessionActive, UpdatedAt: at}
}

func (s *AppStore) GetSession(sid string) (AppSession, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[sid]
	if !ok {
		return AppSession{}, false
	}
	return *sess, true
}

func (s *AppStore) HasProcessed(jti string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.processed[jti]
	return ok
}

// Process applies a verified logout token. It returns whether the token was
// already processed and the session state observed during this call.
func (s *AppStore) Process(claims LogoutClaims, at time.Time) (duplicate bool, state SessionState, found bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, seen := s.processed[claims.JWTID]; seen {
		duplicate = true
	} else {
		s.processed[claims.JWTID] = at
	}

	sess, ok := s.sessions[claims.SessionID]
	if !ok {
		return duplicate, "", false
	}
	state = sess.State
	if !duplicate && sess.State == SessionActive {
		sess.State = SessionLoggedOut
		sess.UpdatedAt = at
	}
	return duplicate, state, true
}
