package callback

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Application is a registered OIDC client application.
type Application struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	RedirectURIs []string  `json:"redirect_uris"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// AuditRecord preserves the before/after values of every redirect URI
// change so administrators can review what actually happened.
type AuditRecord struct {
	ID        string    `json:"id"`
	AppID     string    `json:"app_id"`
	Action    string    `json:"action"` // "create" or "update"
	Before    []string  `json:"before"`
	After     []string  `json:"after"`
	Actor     string    `json:"actor,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// storeData is the on-disk JSON layout.
type storeData struct {
	Apps   map[string]*Application `json:"apps"`
	Audits []AuditRecord           `json:"audits"`
}

// Store persists applications and audit records in a single JSON file.
// The zero value is not usable; open it with OpenStore.
type Store struct {
	mu   sync.Mutex
	path string
	data storeData
}

// OpenStore loads the JSON file at path. A missing file starts empty.
func OpenStore(path string) (*Store, error) {
	s := &Store{path: path}
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		s.data = storeData{Apps: map[string]*Application{}}
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read store: %w", err)
	}
	if err := json.Unmarshal(raw, &s.data); err != nil {
		return nil, fmt.Errorf("parse store %s: %w", path, err)
	}
	if s.data.Apps == nil {
		s.data.Apps = map[string]*Application{}
	}
	return s, nil
}

// GetApp returns a copy of the application or nil.
func (s *Store) GetApp(id string) *Application {
	s.mu.Lock()
	defer s.mu.Unlock()
	app, ok := s.data.Apps[id]
	if !ok {
		return nil
	}
	cp := *app
	cp.RedirectURIs = append([]string(nil), app.RedirectURIs...)
	return &cp
}

// ListApps returns copies of all applications.
func (s *Store) ListApps() []*Application {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*Application, 0, len(s.data.Apps))
	for _, app := range s.data.Apps {
		cp := *app
		cp.RedirectURIs = append([]string(nil), app.RedirectURIs...)
		out = append(out, &cp)
	}
	return out
}

// Audits returns a copy of the audit trail.
func (s *Store) Audits() []AuditRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]AuditRecord(nil), s.data.Audits...)
}

// SaveApp upserts the application and appends the audit record
// atomically (single file write).
func (s *Store) SaveApp(app *Application, audit AuditRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := *app
	cp.RedirectURIs = append([]string(nil), app.RedirectURIs...)
	s.data.Apps[app.ID] = &cp
	s.data.Audits = append(s.data.Audits, audit)
	return s.flushLocked()
}

func (s *Store) flushLocked() error {
	raw, err := json.MarshalIndent(&s.data, "", "  ")
	if err != nil {
		return fmt.Errorf("encode store: %w", err)
	}
	if dir := filepath.Dir(s.path); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create store dir: %w", err)
		}
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("write store: %w", err)
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return fmt.Errorf("commit store: %w", err)
	}
	return nil
}
