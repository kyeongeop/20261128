package audit

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// LogFileName is the append-only JSONL file inside the data directory.
const LogFileName = "audit.log"

// Store is an append-only audit log backed by a JSON Lines file.
// All reads are served from an in-memory index rebuilt on startup.
type Store struct {
	mu      sync.RWMutex
	path    string
	events  []Event
	lastSeq int64
}

// Open loads the log file, creating it together with its directory if absent.
func Open(dataDir string) (*Store, error) {
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}
	store := &Store{path: filepath.Join(dataDir, LogFileName)}
	if err := store.load(); err != nil {
		return nil, err
	}
	return store, nil
}

func (s *Store) load() error {
	file, err := os.OpenFile(s.path, os.O_RDONLY|os.O_CREATE, 0o644)
	if err != nil {
		return fmt.Errorf("open audit log: %w", err)
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var event Event
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			return fmt.Errorf("corrupt audit record: %w", err)
		}
		s.events = append(s.events, event)
		if event.Seq > s.lastSeq {
			s.lastSeq = event.Seq
		}
	}
	return scanner.Err()
}

// Append assigns the next sequence number, persists the event and indexes it.
func (s *Store) Append(event Event) (Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	event.Seq = s.lastSeq + 1
	if event.Time == "" {
		event.Time = time.Now().UTC().Format(time.RFC3339Nano)
	}
	raw, err := json.Marshal(event)
	if err != nil {
		return Event{}, fmt.Errorf("encode audit event: %w", err)
	}
	raw = append(raw, '\n')

	file, err := os.OpenFile(s.path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o644)
	if err != nil {
		return Event{}, fmt.Errorf("open audit log for append: %w", err)
	}
	if _, err := file.Write(raw); err != nil {
		file.Close()
		return Event{}, fmt.Errorf("append audit event: %w", err)
	}
	if err := file.Close(); err != nil {
		return Event{}, fmt.Errorf("flush audit event: %w", err)
	}

	s.events = append(s.events, event)
	s.lastSeq = event.Seq
	return event, nil
}

// Len returns the number of stored events.
func (s *Store) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.events)
}

// Filter selects events. Within one field multiple values are OR-combined;
// different fields are AND-combined. Empty fields impose no restriction.
type Filter struct {
	Packages  []string
	Versions  []string
	Users     []string
	Actions   []string
	Clients   []string
	RequestID string
	ReleaseID string
	From      time.Time
	To        time.Time
}

// Search returns redacted events in original (append) order, starting after
// the event identified by cursor and limited to limit records.
func (s *Store) Search(filter Filter, cursor int64, limit int) (events []Event, nextCursor int64, hasMore bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	matched := make([]Event, 0, limit+1)
	for _, event := range s.events {
		if event.Seq <= cursor || !filter.matches(event) {
			continue
		}
		if len(matched) < limit {
			matched = append(matched, Redact(event))
		} else {
			return matched, matched[len(matched)-1].Seq, true
		}
	}
	return matched, 0, false
}

// All returns every redacted event matching filter in original order.
func (s *Store) All(filter Filter) []Event {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]Event, 0, len(s.events))
	for _, event := range s.events {
		if filter.matches(event) {
			out = append(out, Redact(event))
		}
	}
	return out
}

// ExpandRelease returns every event tied to one release, ordered by sequence:
// the upload that minted the release id plus its sign/quarantine/download chain.
func (s *Store) ExpandRelease(releaseID string) ([]Event, error) {
	if strings.TrimSpace(releaseID) == "" {
		return nil, errors.New("releaseId is required")
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	var out []Event
	for _, event := range s.events {
		if event.ReleaseID == releaseID {
			out = append(out, Redact(event))
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Seq < out[j].Seq })
	return out, nil
}

func (f Filter) matches(event Event) bool {
	if !contains(f.Packages, event.Package) ||
		!contains(f.Versions, event.Version) ||
		!contains(f.Users, event.User) ||
		!contains(f.Actions, event.Action) ||
		!contains(f.Clients, event.Client) {
		return false
	}
	if f.RequestID != "" && event.RequestID != f.RequestID {
		return false
	}
	if f.ReleaseID != "" && event.ReleaseID != f.ReleaseID {
		return false
	}
	if !f.From.IsZero() || !f.To.IsZero() {
		ts, err := event.TimeOf()
		if err != nil {
			return false
		}
		if !f.From.IsZero() && ts.Before(f.From) {
			return false
		}
		if !f.To.IsZero() && ts.After(f.To) {
			return false
		}
	}
	return true
}

func contains(allowed []string, value string) bool {
	if len(allowed) == 0 {
		return true
	}
	for _, candidate := range allowed {
		if candidate == value {
			return true
		}
	}
	return false
}

// WriteNDJSON streams redacted, order-preserving events as JSON Lines.
func WriteNDJSON(out io.Writer, events []Event) error {
	encoder := json.NewEncoder(out)
	for _, event := range events {
		if err := encoder.Encode(event); err != nil {
			return err
		}
	}
	return nil
}
