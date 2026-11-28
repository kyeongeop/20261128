package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// Store 持久化文件与分享记录。所有状态落盘到 dir 下的 JSON 文件，
// 过期判断基于记录中的时间戳与当前时间，不依赖内存计时器，
// 因此进程重启后状态可完整恢复。
type Store struct {
	dir string
	now func() time.Time

	mu     sync.Mutex
	files  map[string]StoredFile
	shares map[string]Share
}

// StoredFile 是一个已上传文件的元数据；内容保存在 dir/files/<id>。
type StoredFile struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Size int64  `json:"size"`
}

type storeSnapshot struct {
	Files  []StoredFile `json:"files"`
	Shares []Share      `json:"shares"`
}

// OpenStore 加载 dir 下的持久化状态；目录不存在或为空时从零开始。
func OpenStore(dir string, now func() time.Time) (*Store, error) {
	if now == nil {
		now = time.Now
	}
	s := &Store{
		dir:    dir,
		now:    now,
		files:  map[string]StoredFile{},
		shares: map[string]Share{},
	}
	for _, sub := range []string{"files", "thumbs"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			return nil, err
		}
	}
	data, err := os.ReadFile(s.statePath())
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var snap storeSnapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return nil, fmt.Errorf("load state: %w", err)
	}
	for _, f := range snap.Files {
		s.files[f.ID] = f
	}
	for _, sh := range snap.Shares {
		s.shares[sh.ID] = sh
	}
	return s, nil
}

func (s *Store) statePath() string { return filepath.Join(s.dir, "state.json") }

// saveLocked 将当前状态原子写入 state.json（临时文件 + rename）。
func (s *Store) saveLocked() error {
	snap := storeSnapshot{
		Files:  make([]StoredFile, 0, len(s.files)),
		Shares: make([]Share, 0, len(s.shares)),
	}
	for _, f := range s.files {
		snap.Files = append(snap.Files, f)
	}
	for _, sh := range s.shares {
		snap.Shares = append(snap.Shares, sh)
	}
	sort.Slice(snap.Files, func(i, j int) bool { return snap.Files[i].ID < snap.Files[j].ID })
	sort.Slice(snap.Shares, func(i, j int) bool { return snap.Shares[i].ID < snap.Shares[j].ID })
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.statePath() + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, s.statePath())
}

// AddFile 登记一个文件并把内容写入 dir/files/<id>。
func (s *Store) AddFile(name string, content []byte) (StoredFile, error) {
	f := StoredFile{ID: newID(), Name: name, Size: int64(len(content))}
	if err := os.WriteFile(s.filePath(f.ID), content, 0o644); err != nil {
		return StoredFile{}, err
	}
	// 缩略图：演示用，取内容前 64 字节作为“缩略”数据。
	thumb := content
	if len(thumb) > 64 {
		thumb = thumb[:64]
	}
	if err := os.WriteFile(s.thumbPath(f.ID), thumb, 0o644); err != nil {
		return StoredFile{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.files[f.ID] = f
	return f, s.saveLocked()
}

func (s *Store) filePath(id string) string  { return filepath.Join(s.dir, "files", id) }
func (s *Store) thumbPath(id string) string { return filepath.Join(s.dir, "thumbs", id) }

// File 返回文件元数据。
func (s *Store) File(id string) (StoredFile, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.files[id]
	return f, ok
}

// FileContent 读取文件内容。
func (s *Store) FileContent(id string) ([]byte, error) {
	return os.ReadFile(s.filePath(id))
}

// ThumbContent 读取缩略图内容。
func (s *Store) ThumbContent(id string) ([]byte, error) {
	return os.ReadFile(s.thumbPath(id))
}

// CreateShare 创建分享并立即持久化。
func (s *Store) CreateShare(fileID, creator, ttl string) (Share, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.files[fileID]; !ok {
		return Share{}, fs.ErrNotExist
	}
	sh, err := newShare(fileID, creator, ttl, s.now())
	if err != nil {
		return Share{}, err
	}
	s.shares[sh.ID] = sh
	return sh, s.saveLocked()
}

// Share 返回分享记录。
func (s *Store) Share(id string) (Share, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sh, ok := s.shares[id]
	return sh, ok
}

// RevokeShare 撤销分享；只有创建者可以撤销。结果立即落盘。
func (s *Store) RevokeShare(id, user string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sh, ok := s.shares[id]
	if !ok {
		return fs.ErrNotExist
	}
	if sh.Creator != user {
		return errForbidden
	}
	sh.Revoked = true
	s.shares[id] = sh
	return s.saveLocked()
}

var errForbidden = errors.New("only the creator can revoke this share")
