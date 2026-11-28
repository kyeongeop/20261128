package callback

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ErrNotWhitelisted is returned (wrapped) when a redirect URI host is not
// covered by any whitelist rule.
var ErrNotWhitelisted = errors.New("redirect URI host is not whitelisted")

// URIResult reports the normalization and whitelist outcome for one
// submitted redirect URI.
type URIResult struct {
	Normalized *NormalizedURI  `json:"normalized"`
	MatchedBy  *WhitelistEntry `json:"matched_by,omitempty"`
	Warnings   []string        `json:"warnings,omitempty"`
}

// PendingChange is a prepared, not yet applied redirect URI update. It is
// returned to the administrator for review and must be confirmed with its
// token before it takes effect.
type PendingChange struct {
	AppID        string      `json:"app_id"`
	Before       []string    `json:"before"`
	After        []string    `json:"after"`
	Results      []URIResult `json:"results"`
	ConfirmToken string      `json:"confirm_token"`
	ExpiresAt    time.Time   `json:"expires_at"`
}

// Service wires normalization, whitelist checks, the two-step update
// confirmation and the audit trail together.
type Service struct {
	mu        sync.Mutex
	store     *Store
	whitelist *Whitelist
	secret    []byte
	pending   map[string]*pendingEntry
	now       func() time.Time
	// ConfirmTTL bounds how long a confirmation token stays valid.
	ConfirmTTL time.Duration
}

type pendingEntry struct {
	change *PendingChange
	actor  string
}

// NewService builds a Service. secret signs confirmation tokens; when nil a
// random key is generated (tokens then do not survive restarts).
func NewService(store *Store, wl *Whitelist, secret []byte) (*Service, error) {
	if store == nil {
		return nil, fmt.Errorf("store is required")
	}
	if wl == nil {
		return nil, fmt.Errorf("whitelist is required")
	}
	if len(secret) == 0 {
		secret = make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			return nil, fmt.Errorf("generate token secret: %w", err)
		}
	}
	return &Service{
		store:      store,
		whitelist:  wl,
		secret:     secret,
		pending:    map[string]*pendingEntry{},
		now:        time.Now,
		ConfirmTTL: 10 * time.Minute,
	}, nil
}

// Whitelist exposes the configured rules for display.
func (s *Service) Whitelist() *Whitelist { return s.whitelist }

// validateURIs normalizes every raw URI and checks it against the
// whitelist. All URIs must pass; the per-URI results (including the
// host diffs shown to the administrator) are always returned.
func (s *Service) validateURIs(rawURIs []string) ([]string, []URIResult, error) {
	if len(rawURIs) == 0 {
		return nil, nil, fmt.Errorf("at least one redirect URI is required")
	}
	canonical := make([]string, 0, len(rawURIs))
	results := make([]URIResult, 0, len(rawURIs))
	seen := map[string]struct{}{}
	for _, raw := range rawURIs {
		norm, err := NormalizeURI(raw)
		if err != nil {
			return nil, results, err
		}
		res := URIResult{Normalized: norm}
		entry := s.whitelist.Lookup(norm.Host)
		if entry == nil {
			return nil, results, fmt.Errorf("%w: %s", ErrNotWhitelisted, norm.Host)
		}
		res.MatchedBy = entry
		// Surface the difference between the submitted host and the
		// host that will actually be stored, plus the rule that
		// authorized it.
		for _, d := range norm.Diffs {
			res.Warnings = append(res.Warnings, "normalized: "+d)
		}
		if entry.Mode == MatchSubdomain && norm.Host != entry.Host {
			res.Warnings = append(res.Warnings,
				fmt.Sprintf("host %q accepted via subdomain rule %q", norm.Host, entry.Host))
		}
		if _, dup := seen[norm.Canonical]; dup {
			return nil, results, fmt.Errorf("duplicate redirect URI after normalization: %s", norm.Canonical)
		}
		seen[norm.Canonical] = struct{}{}
		canonical = append(canonical, norm.Canonical)
		results = append(results, res)
	}
	sort.Strings(canonical)
	return canonical, results, nil
}

// Register creates a new application. The returned results carry the
// normalization diffs so the console can display how the stored host
// differs from what the administrator typed.
func (s *Service) Register(id, name string, rawURIs []string, actor string) (*Application, []URIResult, error) {
	if strings.TrimSpace(id) == "" {
		return nil, nil, fmt.Errorf("application id is required")
	}
	if s.store.GetApp(id) != nil {
		return nil, nil, fmt.Errorf("application %q already exists", id)
	}
	canonical, results, err := s.validateURIs(rawURIs)
	if err != nil {
		return nil, results, err
	}
	now := s.now().UTC()
	app := &Application{
		ID:           id,
		Name:         name,
		RedirectURIs: canonical,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	audit := AuditRecord{
		ID:        newID("aud"),
		AppID:     id,
		Action:    "create",
		Before:    nil,
		After:     append([]string(nil), canonical...),
		Actor:     actor,
		CreatedAt: now,
	}
	if err := s.store.SaveApp(app, audit); err != nil {
		return nil, nil, err
	}
	return app, results, nil
}

// PrepareUpdate validates the new redirect URIs and stages a pending
// change. Nothing is persisted until ConfirmUpdate is called with the
// returned token. The before/after values are included so the
// administrator can review the exact difference first.
func (s *Service) PrepareUpdate(appID string, rawURIs []string, actor string) (*PendingChange, error) {
	app := s.store.GetApp(appID)
	if app == nil {
		return nil, fmt.Errorf("application %q not found", appID)
	}
	canonical, results, err := s.validateURIs(rawURIs)
	if err != nil {
		return nil, err
	}
	now := s.now().UTC()
	change := &PendingChange{
		AppID:   appID,
		Before:  append([]string(nil), app.RedirectURIs...),
		After:   canonical,
		Results: results,
	}
	change.ExpiresAt = now.Add(s.ConfirmTTL)
	token, err := s.signChange(change, now)
	if err != nil {
		return nil, err
	}
	change.ConfirmToken = token

	s.mu.Lock()
	s.pending[token] = &pendingEntry{change: change, actor: actor}
	s.mu.Unlock()
	return change, nil
}

// ConfirmUpdate applies a previously prepared change. The token binds the
// exact before/after values, so any modification after PrepareUpdate was
// issued invalidates the confirmation.
func (s *Service) ConfirmUpdate(appID, token string) (*Application, *AuditRecord, error) {
	s.mu.Lock()
	entry, ok := s.pending[token]
	if ok {
		delete(s.pending, token)
	}
	s.mu.Unlock()
	if !ok || entry.change.AppID != appID {
		return nil, nil, fmt.Errorf("unknown or already consumed confirmation token")
	}
	change := entry.change
	if s.now().UTC().After(change.ExpiresAt) {
		return nil, nil, fmt.Errorf("confirmation token expired at %s", change.ExpiresAt.Format(time.RFC3339))
	}
	expected, err := s.signChange(change, change.ExpiresAt.Add(-s.ConfirmTTL))
	if err != nil || !hmac.Equal([]byte(expected), []byte(token)) {
		return nil, nil, fmt.Errorf("confirmation token mismatch")
	}

	app := s.store.GetApp(appID)
	if app == nil {
		return nil, nil, fmt.Errorf("application %q not found", appID)
	}
	now := s.now().UTC()
	app.RedirectURIs = append([]string(nil), change.After...)
	app.UpdatedAt = now
	audit := AuditRecord{
		ID:        newID("aud"),
		AppID:     appID,
		Action:    "update",
		Before:    append([]string(nil), change.Before...),
		After:     append([]string(nil), change.After...),
		Actor:     entry.actor,
		CreatedAt: now,
	}
	if err := s.store.SaveApp(app, audit); err != nil {
		return nil, nil, err
	}
	return app, &audit, nil
}

// signChange derives the HMAC confirmation token for a pending change.
// issuedAt is the moment PrepareUpdate ran; it is recovered from the
// expiry during confirmation.
func (s *Service) signChange(change *PendingChange, issuedAt time.Time) (string, error) {
	payload, err := json.Marshal(struct {
		AppID    string    `json:"app_id"`
		Before   []string  `json:"before"`
		After    []string  `json:"after"`
		IssuedAt time.Time `json:"issued_at"`
	}{
		AppID:    change.AppID,
		Before:   change.Before,
		After:    change.After,
		IssuedAt: issuedAt,
	})
	if err != nil {
		return "", fmt.Errorf("encode confirmation payload: %w", err)
	}
	mac := hmac.New(sha256.New, s.secret)
	mac.Write(payload)
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// newID returns a random identifier with the given prefix, e.g. "aud_3f9c...".
func newID(prefix string) string {
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		// crypto/rand failure is not recoverable here; fall back to a
		// timestamp-based suffix so callers still get a unique-ish id.
		return prefix + "_" + strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	return prefix + "_" + hex.EncodeToString(buf)
}
