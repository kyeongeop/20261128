package store

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var (
	ErrNotFound  = errors.New("not found")
	ErrConflict  = errors.New("conflict")
	ErrInvalid   = errors.New("invalid input")
	ErrProtected = errors.New("protected resource")
)

const RootID = "root"

type Store struct {
	mu    sync.RWMutex
	path  string
	state State
	now   func() time.Time
}

func Open(path string) (*Store, error) {
	s := &Store{
		path: path,
		state: State{
			Version: 1,
			Users:   make(map[string]User),
			Nodes:   make(map[string]*Node),
			Grants:  make(map[string]map[string]string),
		},
		now: time.Now,
	}

	data, err := os.ReadFile(path)
	switch {
	case err == nil:
		if len(strings.TrimSpace(string(data))) > 0 {
			if err := json.Unmarshal(data, &s.state); err != nil {
				return nil, fmt.Errorf("decode state: %w", err)
			}
		}
	case !errors.Is(err, os.ErrNotExist):
		return nil, fmt.Errorf("read state: %w", err)
	}

	s.normalize()
	if len(s.state.Nodes) == 0 {
		s.seed()
	}
	if err := s.saveLocked(); err != nil {
		return nil, err
	}
	return s, nil
}

func NewMemory() *Store {
	s := &Store{
		state: State{
			Version: 1,
			Users:   make(map[string]User),
			Nodes:   make(map[string]*Node),
			Grants:  make(map[string]map[string]string),
		},
		now: time.Now,
	}
	s.seed()
	return s
}

func (s *Store) normalize() {
	if s.state.Version == 0 {
		s.state.Version = 1
	}
	if s.state.Users == nil {
		s.state.Users = make(map[string]User)
	}
	if s.state.Nodes == nil {
		s.state.Nodes = make(map[string]*Node)
	}
	if s.state.Grants == nil {
		s.state.Grants = make(map[string]map[string]string)
	}
}

func (s *Store) saveLocked() error {
	if s.path == "" {
		return nil
	}
	data, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return fmt.Errorf("encode state: %w", err)
	}
	data = append(data, '\n')

	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create data directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".state-*.tmp")
	if err != nil {
		return fmt.Errorf("create state temp file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("write state: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("sync state: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close state: %w", err)
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		return fmt.Errorf("replace state: %w", err)
	}
	return nil
}

func newID(prefix string) (string, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate id: %w", err)
	}
	return prefix + "-" + hex.EncodeToString(raw[:]), nil
}

func (s *Store) seed() {
	now := s.now().UTC()
	users := []User{
		{ID: "u-lin", Username: "lin", DisplayName: "林晓"},
		{ID: "u-alice-1", Username: "alice", DisplayName: "Alice Chen"},
		{ID: "u-alice-2", Username: "alice", DisplayName: "Alice Chen (外包)"},
		{ID: "u-bob", Username: "bob", DisplayName: "Bob Li"},
	}
	for _, user := range users {
		s.state.Users[user.ID] = user
	}
	nodes := []*Node{
		{ID: RootID, Name: "共享", Type: NodeFolder, CreatedAt: now, UpdatedAt: now},
		{ID: "folder-team", Name: "团队", Type: NodeFolder, ParentID: RootID, CreatedAt: now, UpdatedAt: now},
		{ID: "folder-eng", Name: "工程", Type: NodeFolder, ParentID: "folder-team", CreatedAt: now, UpdatedAt: now},
		{ID: "folder-specs", Name: "规格", Type: NodeFolder, ParentID: "folder-eng", CreatedAt: now, UpdatedAt: now},
		{ID: "file-architecture", Name: "架构说明.md", Type: NodeFile, ParentID: "folder-specs", CreatedAt: now, UpdatedAt: now},
		{ID: "file-budget", Name: "预算.csv", Type: NodeFile, ParentID: "folder-team", CreatedAt: now, UpdatedAt: now},
	}
	for _, node := range nodes {
		s.state.Nodes[node.ID] = node
	}
	s.state.Grants[RootID] = map[string]string{"u-lin": RoleManager}
	s.state.Grants["folder-team"] = map[string]string{"u-alice-1": RoleEditor}
	s.state.Grants["folder-eng"] = map[string]string{"u-alice-2": RoleViewer}
	s.state.Grants["folder-specs"] = map[string]string{"u-bob": RoleEditor}
	s.state.Grants["file-architecture"] = map[string]string{"u-alice-1": RoleViewer}
}
