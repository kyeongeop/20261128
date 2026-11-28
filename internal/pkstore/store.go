// Package pkstore persists uploaded tar packages and their metadata on the
// local filesystem without any external service.
package pkstore

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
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

// Package lifecycle states.
const (
	StateUploaded    = "uploaded"
	StateSigned      = "signed"
	StateQuarantined = "quarantined"
	StatePublished   = "published"
)

// Meta describes one package version on disk.
type Meta struct {
	Package    string    `json:"package"`
	Version    string    `json:"version"`
	SHA256     string    `json:"sha256"`
	Size       int64     `json:"size"`
	ReleaseID  string    `json:"releaseId"`
	State      string    `json:"state"`
	UploadedBy string    `json:"uploadedBy"`
	UploadedAt time.Time `json:"uploadedAt"`
	UpdatedAt  time.Time `json:"updatedAt"`
}

var (
	// ErrNotFound means the package version has never been uploaded.
	ErrNotFound = errors.New("package version not found")
	// ErrInvalidTar means the stream is not a readable tar archive.
	ErrInvalidTar = errors.New("invalid tar archive")
)

// Store keeps package blobs and metadata under dataDir/packages.
type Store struct {
	mu   sync.RWMutex
	root string
}

// New creates the on-disk layout if needed.
func New(dataDir string) (*Store, error) {
	root := filepath.Join(dataDir, "packages")
	if err := os.MkdirAll(filepath.Join(root, "blobs"), 0o755); err != nil {
		return nil, fmt.Errorf("create package store: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(root, "meta"), 0o755); err != nil {
		return nil, fmt.Errorf("create meta store: %w", err)
	}
	return &Store{root: root}, nil
}

// Save validates reader as a tar archive, hashes it with sha256, stores the
// blob and writes the version metadata.
func (s *Store) Save(pkg, version, releaseID, user string, reader io.Reader) (Meta, error) {
	if !validName(pkg) || !validName(version) {
		return Meta{}, fmt.Errorf("package and version must be non-empty safe identifiers")
	}

	blobPath := s.blobPath(pkg, version)
	tmpPath := blobPath + ".tmp"
	file, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return Meta{}, fmt.Errorf("create blob: %w", err)
	}

	hasher := sha256.New()
	multi := io.MultiWriter(file, hasher)
	if _, err := io.Copy(multi, reader); err != nil {
		file.Close()
		os.Remove(tmpPath)
		return Meta{}, fmt.Errorf("store upload: %w", err)
	}
	if err := file.Close(); err != nil {
		os.Remove(tmpPath)
		return Meta{}, err
	}

	if err := verifyTar(tmpPath); err != nil {
		os.Remove(tmpPath)
		return Meta{}, err
	}
	if err := os.Rename(tmpPath, blobPath); err != nil {
		return Meta{}, fmt.Errorf("finalize blob: %w", err)
	}

	info, err := os.Stat(blobPath)
	if err != nil {
		return Meta{}, err
	}
	now := time.Now().UTC()
	meta := Meta{
		Package:    pkg,
		Version:    version,
		SHA256:     hex.EncodeToString(hasher.Sum(nil)),
		Size:       info.Size(),
		ReleaseID:  releaseID,
		State:      StateUploaded,
		UploadedBy: user,
		UploadedAt: now,
		UpdatedAt:  now,
	}
	if err := s.writeMeta(meta); err != nil {
		return Meta{}, err
	}
	return meta, nil
}

// Get loads metadata for one package version.
func (s *Store) Get(pkg, version string) (Meta, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.readMeta(pkg, version)
}

// SetState updates the lifecycle state.
func (s *Store) SetState(pkg, version, state string) (Meta, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	meta, err := s.readMeta(pkg, version)
	if err != nil {
		return Meta{}, err
	}
	meta.State = state
	meta.UpdatedAt = time.Now().UTC()
	return meta, s.writeMeta(meta)
}

// OpenBlob opens the stored tar blob for streaming downloads.
func (s *Store) OpenBlob(pkg, version string) (*os.File, Meta, error) {
	meta, err := s.Get(pkg, version)
	if err != nil {
		return nil, Meta{}, err
	}
	file, err := os.Open(s.blobPath(pkg, version))
	if err != nil {
		return nil, Meta{}, err
	}
	return file, meta, nil
}

// List returns all stored versions, newest upload first.
func (s *Store) List() ([]Meta, error) {
	entries, err := os.ReadDir(filepath.Join(s.root, "meta"))
	if err != nil {
		return nil, err
	}
	out := make([]Meta, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(s.root, "meta", entry.Name()))
		if err != nil {
			return nil, err
		}
		var meta Meta
		if err := json.Unmarshal(raw, &meta); err != nil {
			return nil, err
		}
		out = append(out, meta)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UploadedAt.After(out[j].UploadedAt) })
	return out, nil
}

func verifyTar(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()

	reader := tar.NewReader(file)
	entries := 0
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidTar, err)
		}
		if header == nil || strings.Contains(header.Name, "..") {
			return fmt.Errorf("%w: unsafe entry name", ErrInvalidTar)
		}
		entries++
	}
	if entries == 0 {
		return fmt.Errorf("%w: empty archive", ErrInvalidTar)
	}
	return nil
}

func (s *Store) readMeta(pkg, version string) (Meta, error) {
	raw, err := os.ReadFile(s.metaPath(pkg, version))
	if errors.Is(err, os.ErrNotExist) {
		return Meta{}, ErrNotFound
	}
	if err != nil {
		return Meta{}, err
	}
	var meta Meta
	if err := json.Unmarshal(raw, &meta); err != nil {
		return Meta{}, err
	}
	return meta, nil
}

func (s *Store) writeMeta(meta Meta) error {
	raw, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(s.metaPath(meta.Package, meta.Version), raw, 0o644)
}

func (s *Store) metaPath(pkg, version string) string {
	return filepath.Join(s.root, "meta", pkg+"@"+version+".json")
}

func (s *Store) blobPath(pkg, version string) string {
	return filepath.Join(s.root, "blobs", pkg+"@"+version+".tar")
}

func validName(value string) bool {
	if value == "" || strings.ContainsAny(value, "/\\@\x00") {
		return false
	}
	return true
}
