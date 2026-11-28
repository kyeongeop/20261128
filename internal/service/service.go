// Package service implements the business logic of the internal package
// repository, including the deletion cooling-off state machine.
package service

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"pkgrepo/internal/store"
)

// Sentinel errors mapped to HTTP status codes by the handler layer.
var (
	ErrNotFound      = errors.New("package not found")
	ErrAlreadyExists = errors.New("package already exists")
	ErrBadRequest    = errors.New("invalid request")
)

// Config holds service-wide configuration.
type Config struct {
	// Cooldown is the length of the deletion cooling-off period.
	Cooldown time.Duration
	// Now is overridable in tests; nil means time.Now.
	Now func() time.Time
}

// Service is the single repository service.
type Service struct {
	st  *store.Store
	dir string
	cfg Config
}

// New constructs a service over the given on-disk store directory.
func New(dataDir string, cfg Config) (*Service, error) {
	if cfg.Cooldown <= 0 {
		cfg.Cooldown = 7 * 24 * time.Hour
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	st, err := store.Open(dataDir)
	if err != nil {
		return nil, err
	}
	return &Service{st: st, dir: dataDir, cfg: cfg}, nil
}

func (s *Service) now() time.Time { return s.cfg.Now().UTC() }

// Upload validates and stores a tar payload as a new package version.
// The content hash is computed while streaming into the content-addressed
// blob store; the tar structure is validated via archive/tar.
func (s *Service) Upload(name, version, uploader string, r io.Reader) (*store.Package, string, error) {
	if err := validNameVersion(name, version); err != nil {
		return nil, "", err
	}
	if uploader == "" {
		return nil, "", errors.New("uploader is required")
	}

	tmp, err := os.CreateTemp(s.dir, "upload-*.tmp")
	if err != nil {
		return nil, "", err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	// Stream the whole payload to a temp file first. Hashing and tar
	// validation then operate on exactly the bytes that will be stored, so
	// the digest matches what a client computes over the same file.
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmp, h), r); err != nil {
		tmp.Close()
		return nil, "", err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if err := tmp.Close(); err != nil {
		return nil, "", err
	}

	validated, err := os.Open(tmpName)
	if err != nil {
		return nil, "", err
	}
	entries, err := validateTar(validated)
	validated.Close()
	if err != nil {
		return nil, "", err
	}
	if entries == 0 {
		return nil, "", fmt.Errorf("%w: empty tar archive", ErrBadRequest)
	}

	s.st.Lock()
	defer s.st.Unlock()
	snap := s.st.SnapshotLocked()
	key := name + "@" + version
	if existing, ok := snap.Packages[key]; ok && existing.Status != store.StatusDeleted {
		return nil, "", fmt.Errorf("%w: %s", ErrAlreadyExists, key)
	}

	blobPath := store.BlobPath(s.dir, sum)
	if _, err := os.Stat(blobPath); errors.Is(err, os.ErrNotExist) {
		if err := os.Link(tmpName, blobPath); err != nil {
			return nil, "", err
		}
	} else if err != nil {
		return nil, "", err
	}

	pkg := &store.Package{
		Name:     name,
		Version:  version,
		SHA256:   sum,
		Uploader: uploader,
		Uploaded: s.now(),
		Status:   store.StatusActive,
	}
	if fi, err := os.Stat(blobPath); err == nil {
		pkg.Size = fi.Size()
	}
	s.st.PutPackageLocked(pkg)
	if err := s.st.SaveLocked(); err != nil {
		return nil, "", err
	}
	return pkg, sum, nil
}

// Download opens a package payload and records the download. Packages in
// pending_delete stay downloadable so existing pipelines keep working.
func (s *Service) Download(name, version, who string) (*os.File, *store.Package, error) {
	if err := validNameVersion(name, version); err != nil {
		return nil, nil, err
	}
	s.st.Lock()
	defer s.st.Unlock()
	pkg, ok := s.st.SnapshotLocked().Packages[name+"@"+version]
	if !ok {
		return nil, nil, ErrNotFound
	}
	if pkg.Status == store.StatusDeleted {
		return nil, nil, ErrNotFound
	}
	f, err := os.Open(store.BlobPath(s.dir, pkg.SHA256))
	if err != nil {
		return nil, nil, err
	}
	s.st.AppendDownloadLocked(store.DownloadRecord{
		ID:      fmt.Sprintf("dl-%d", s.st.NextSeqLocked()),
		Name:    name,
		Version: version,
		Who:     who,
		At:      s.now(),
	})
	if err := s.st.SaveLocked(); err != nil {
		f.Close()
		return nil, nil, err
	}
	return f, pkg, nil
}

// RegisterBuild records a pipeline build and the package versions it uses.
func (s *Service) RegisterBuild(who string, uses []store.PackageRef) (*store.Build, error) {
	if who == "" {
		return nil, errors.New("build owner is required")
	}
	if len(uses) == 0 {
		return nil, fmt.Errorf("%w: build must reference at least one package", ErrBadRequest)
	}
	for _, ref := range uses {
		if err := validNameVersion(ref.Name, ref.Version); err != nil {
			return nil, err
		}
	}
	s.st.Lock()
	defer s.st.Unlock()
	snap := s.st.SnapshotLocked()
	for _, ref := range uses {
		pkg, ok := snap.Packages[ref.Key()]
		if !ok || pkg.Status == store.StatusDeleted {
			return nil, fmt.Errorf("%w: referenced package %s is not available", ErrBadRequest, ref.Key())
		}
	}
	build := &store.Build{
		ID:    fmt.Sprintf("b-%d", s.st.NextSeqLocked()),
		Who:   who,
		At:    s.now(),
		State: "running",
		Uses:  append([]store.PackageRef(nil), uses...),
	}
	s.st.AppendBuildLocked(*build)
	if err := s.st.SaveLocked(); err != nil {
		return nil, err
	}
	return build, nil
}

// FinishBuild marks a previously registered build as terminal.
func (s *Service) FinishBuild(id, state string) (*store.Build, error) {
	if state != "succeeded" && state != "failed" && state != "cancelled" {
		return nil, fmt.Errorf("%w: state must be succeeded, failed or cancelled", ErrBadRequest)
	}
	s.st.Lock()
	defer s.st.Unlock()
	build, err := s.st.UpdateBuildLocked(id, func(b *store.Build) { b.State = state })
	if err != nil {
		return nil, err
	}
	if err := s.st.SaveLocked(); err != nil {
		return nil, err
	}
	return build, nil
}

func validNameVersion(name, version string) error {
	if name == "" || version == "" {
		return fmt.Errorf("%w: name and version are required", ErrBadRequest)
	}
	if strings.ContainsAny(name, "@/") || strings.ContainsAny(version, "@/") {
		return fmt.Errorf("%w: name and version must not contain @ or /", ErrBadRequest)
	}
	return nil
}

// validateTar verifies that r is a non-empty tar archive containing only
// regular files, directories, symlinks or sparse entries with safe paths.
func validateTar(r io.Reader) (int, error) {
	tr := tar.NewReader(r)
	entries := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return entries, nil
		}
		if err != nil {
			return 0, fmt.Errorf("%w: invalid tar: %v", ErrBadRequest, err)
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeDir &&
			hdr.Typeflag != tar.TypeSymlink && hdr.Typeflag != tar.TypeGNUSparse {
			return 0, fmt.Errorf("%w: unsupported tar entry %q", ErrBadRequest, hdr.Name)
		}
		if strings.Contains(hdr.Name, "..") {
			return 0, fmt.Errorf("%w: tar entry path must not contain '..'", ErrBadRequest)
		}
		entries++
		if _, err := io.Copy(io.Discard, tr); err != nil {
			return 0, err
		}
	}
}
