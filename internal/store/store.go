// Package store persists package metadata, download/build records and
// deletion requests for the internal package repository.
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
)

var (
	ErrNotFound = errors.New("not found")
)

// Store is the persistence layer. It keeps all metadata in memory and
// writes it to a single JSON file; package payloads live as content-
// addressed blobs under blobs/.
type Store struct {
	mu   sync.RWMutex
	dir  string
	data *State
}

// Open loads (or initializes) a store rooted at dir.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(filepath.Join(dir, "blobs"), 0o755); err != nil {
		return nil, err
	}
	s := &Store{dir: dir, data: newState()}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) statePath() string { return filepath.Join(s.dir, "state.json") }

func (s *Store) load() error {
	b, err := os.ReadFile(s.statePath())
	if errors.Is(err, os.ErrNotExist) {
		return s.persistLocked()
	}
	if err != nil {
		return err
	}
	var st State
	if err := json.Unmarshal(b, &st); err != nil {
		return fmt.Errorf("parse %s: %w", s.statePath(), err)
	}
	if st.Packages == nil {
		st.Packages = map[string]*Package{}
	}
	if st.Deletes == nil {
		st.Deletes = map[string]*DeleteRequest{}
	}
	s.data = &st
	return nil
}

// persistLocked writes state.json atomically; caller must hold the write lock.
func (s *Store) persistLocked() error {
	b, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.statePath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, s.statePath())
}

// BlobPath returns the on-disk path of a content-addressed package payload.
func BlobPath(dir, sha string) string {
	return filepath.Join(dir, "blobs", sha)
}

func pkgKey(name, version string) string { return name + "@" + version }

func (s *Store) nextSeqLocked() int64 {
	s.data.Seq++
	return s.data.Seq
}

// sortedDeleteIDs returns delete request IDs in creation order.
func sortedDeleteIDs(m map[string]*DeleteRequest) []string {
	ids := make([]string, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		if m[ids[i]].CreatedAt.Equal(m[ids[j]].CreatedAt) {
			return ids[i] < ids[j]
		}
		return m[ids[i]].CreatedAt.Before(m[ids[j]].CreatedAt)
	})
	return ids
}
