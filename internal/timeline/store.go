package timeline

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// FileMeta is the minimal file record the timeline detail page needs.
type FileMeta struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Path      string    `json:"path"`
	OwnerID   string    `json:"owner_id"`
	CreatedAt time.Time `json:"created_at"`
}

// VersionInfo describes one revision so the timeline can jump straight to it.
type VersionInfo struct {
	ID        string    `json:"id"`
	FileID    string    `json:"file_id"`
	Number    int       `json:"number"`
	Label     string    `json:"label,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// Filter narrows a timeline query. Zero values mean "no constraint".
type Filter struct {
	ActorID string
	Action  Action
	From    time.Time
	To      time.Time
}

var (
	ErrNotFound        = errors.New("not found")
	ErrEventTombstoned = errors.New("event was deleted and cannot be re-added")
	ErrDuplicateEvent  = errors.New("duplicate event report")
)

type snapshot struct {
	Files      map[string]FileMeta      `json:"files"`
	Versions   map[string][]VersionInfo `json:"versions"`
	Events     map[string]Event         `json:"events"`
	Tombstones map[string]int64         `json:"tombstones"`
	NextSeq    int64                    `json:"next_seq"`
}

// Store keeps all data in memory and persists each mutation to a single JSON
// file written atomically (temp file + rename), so no external database is
// needed for tests or small deployments.
type Store struct {
	mu         sync.RWMutex
	path       string
	files      map[string]FileMeta
	versions   map[string][]VersionInfo
	events     map[string]Event
	tombstones map[string]int64
	nextSeq    int64
}

// NewStore loads the JSON file at path, starting empty when it does not exist.
func NewStore(path string) (*Store, error) {
	s := &Store{
		path:       path,
		files:      map[string]FileMeta{},
		versions:   map[string][]VersionInfo{},
		events:     map[string]Event{},
		tombstones: map[string]int64{},
		nextSeq:    1,
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var snap snapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return nil, fmt.Errorf("corrupt store file: %w", err)
	}
	if snap.Files != nil {
		s.files = snap.Files
	}
	if snap.Versions != nil {
		s.versions = snap.Versions
	}
	if snap.Events != nil {
		s.events = snap.Events
	}
	if snap.Tombstones != nil {
		s.tombstones = snap.Tombstones
	}
	if snap.NextSeq > 0 {
		s.nextSeq = snap.NextSeq
	}
	return s, nil
}

func (s *Store) persistLocked() error {
	snap := snapshot{
		Files:      s.files,
		Versions:   s.versions,
		Events:     s.events,
		Tombstones: s.tombstones,
		NextSeq:    s.nextSeq,
	}
	data, err := json.MarshalIndent(&snap, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".timeline-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, s.path)
}

func randomID(prefix string) (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return prefix + "_" + hex.EncodeToString(b[:]), nil
}

// CreateFile registers a file and records its "created" event together so the
// two can never drift apart.
func (s *Store) CreateFile(name, path, ownerID string, at time.Time) (FileMeta, Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, err := randomID("file")
	if err != nil {
		return FileMeta{}, Event{}, err
	}
	meta := FileMeta{ID: id, Name: name, Path: path, OwnerID: ownerID, CreatedAt: at}
	version := VersionInfo{
		ID:        id + "_v1",
		FileID:    id,
		Number:    1,
		Label:     "initial",
		CreatedAt: at,
	}
	s.files[id] = meta
	s.versions[id] = []VersionInfo{version}
	in := EventInput{
		FileID:     id,
		Action:     ActionCreated,
		ActorID:    ownerID,
		OccurredAt: at,
		VersionID:  version.ID,
	}
	ev := s.appendLocked(in)
	if err := s.persistLocked(); err != nil {
		return FileMeta{}, Event{}, err
	}
	return meta, ev, nil
}

// AddVersion registers a revision the timeline can link to.
func (s *Store) AddVersion(fileID, label string, at time.Time) (VersionInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.files[fileID]; !ok {
		return VersionInfo{}, ErrNotFound
	}
	existing := s.versions[fileID]
	version := VersionInfo{
		ID:        fmt.Sprintf("%s_v%d", fileID, len(existing)+1),
		FileID:    fileID,
		Number:    len(existing) + 1,
		Label:     label,
		CreatedAt: at,
	}
	s.versions[fileID] = append(existing, version)
	if err := s.persistLocked(); err != nil {
		return VersionInfo{}, err
	}
	return version, nil
}

func (s *Store) appendLocked(in EventInput) Event {
	key := DedupKey(in)
	ev := Event{
		Key:        key,
		FileID:     strings.TrimSpace(in.FileID),
		Sequence:   s.nextSeq,
		Action:     in.Action,
		ActorID:    strings.TrimSpace(in.ActorID),
		OccurredAt: in.OccurredAt.UTC(),
		VersionID:  strings.TrimSpace(in.VersionID),
		TargetUser: strings.TrimSpace(in.TargetUser),
		FromPath:   strings.TrimSpace(in.FromPath),
		ToPath:     strings.TrimSpace(in.ToPath),
		Detail:     strings.TrimSpace(in.Detail),
		ClientID:   strings.TrimSpace(in.ClientID),
	}
	s.nextSeq++
	s.events[key] = ev
	return ev
}

// IngestResult reports what happened to a submitted event.
type IngestResult struct {
	Event     Event
	Duplicate bool
}

// Ingest validates and stores an event, collapsing duplicate reports onto the
// original entry and refusing to resurrect a tombstoned key.
func (s *Store) Ingest(in EventInput) (IngestResult, error) {
	if err := in.Validate(); err != nil {
		return IngestResult{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.files[in.FileID]; !ok {
		return IngestResult{}, ErrNotFound
	}
	if in.VersionID != "" && !s.versionExistsLocked(in.FileID, in.VersionID) {
		return IngestResult{}, fmt.Errorf("%w: version %s", ErrNotFound, in.VersionID)
	}
	key := DedupKey(in)
	if _, dead := s.tombstones[key]; dead {
		return IngestResult{}, ErrEventTombstoned
	}
	if ev, ok := s.events[key]; ok {
		return IngestResult{Event: ev, Duplicate: true}, nil
	}
	ev := s.appendLocked(in)
	if err := s.persistLocked(); err != nil {
		return IngestResult{}, err
	}
	return IngestResult{Event: ev}, nil
}

func (s *Store) versionExistsLocked(fileID, versionID string) bool {
	for _, v := range s.versions[fileID] {
		if v.ID == versionID {
			return true
		}
	}
	return false
}

// DeleteEvent marks an event key as deleted. The tombstone outlives the event
// so duplicate reports of the removed event stay rejected.
func (s *Store) DeleteEvent(key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.events[key]; !ok {
		return ErrNotFound
	}
	delete(s.events, key)
	s.tombstones[key] = time.Now().UnixNano()
	return s.persistLocked()
}

// Timeline returns the file's merged event stream, filtered and sorted with the
// newest activity first (sequence breaks same-timestamp ties).
func (s *Store) Timeline(fileID string, f Filter) ([]Event, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, ok := s.files[fileID]; !ok {
		return nil, ErrNotFound
	}
	out := make([]Event, 0, len(s.events))
	for _, ev := range s.events {
		if ev.FileID != fileID || !f.match(ev) {
			continue
		}
		out = append(out, ev)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].OccurredAt.Equal(out[j].OccurredAt) {
			return out[i].Sequence > out[j].Sequence
		}
		return out[i].OccurredAt.After(out[j].OccurredAt)
	})
	return out, nil
}

func (f Filter) match(ev Event) bool {
	if f.ActorID != "" && ev.ActorID != f.ActorID {
		return false
	}
	if f.Action != "" && ev.Action != f.Action {
		return false
	}
	if !f.From.IsZero() && ev.OccurredAt.Before(f.From) {
		return false
	}
	if !f.To.IsZero() && ev.OccurredAt.After(f.To) {
		return false
	}
	return true
}

// GetFile loads file metadata.
func (s *Store) GetFile(fileID string) (FileMeta, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	meta, ok := s.files[fileID]
	if !ok {
		return FileMeta{}, ErrNotFound
	}
	return meta, nil
}

// ListFiles returns every registered file, oldest first.
func (s *Store) ListFiles() []FileMeta {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]FileMeta, 0, len(s.files))
	for _, meta := range s.files {
		out = append(out, meta)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out
}

// Versions lists a file's revisions in order.
func (s *Store) Versions(fileID string) ([]VersionInfo, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, ok := s.files[fileID]; !ok {
		return nil, ErrNotFound
	}
	out := append([]VersionInfo(nil), s.versions[fileID]...)
	return out, nil
}
