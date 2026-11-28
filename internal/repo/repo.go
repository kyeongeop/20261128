// Package repo stores package tarballs on the local filesystem. No cloud
// services are involved: every byte stays under the configured data dir.
package repo

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"pkgrepo/internal/lock"
	"pkgrepo/internal/scope"
)

var (
	ErrNotFound      = errors.New("package version not found")
	ErrVersionExists = errors.New("package version already exists")
	ErrInvalidTar    = errors.New("invalid tar archive")
	ErrYanked        = errors.New("package version has been revoked")
)

const (
	tarFile    = "package.tar"
	sha256File = "package.tar.sha256"
	yankMarker = "yanked"
)

// Repo is the filesystem-backed package repository.
type Repo struct {
	root     string
	lockPath string
}

// New creates the on-disk layout under dataDir.
func New(dataDir string) (*Repo, error) {
	root := filepath.Join(dataDir, "packages")
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, err
	}
	return &Repo{
		root:     root,
		lockPath: filepath.Join(dataDir, "packages", "packages.lock"),
	}, nil
}

func (r *Repo) versionDir(namespace, name, version string) (string, error) {
	if err := scope.ValidateNamespace(namespace); err != nil {
		return "", err
	}
	if err := scope.ValidateName(name); err != nil {
		return "", err
	}
	if err := scope.ValidateVersion(version); err != nil {
		return "", err
	}
	clean := filepath.Clean(filepath.Join(r.root, filepath.FromSlash(namespace), name, version))
	rel, err := filepath.Rel(r.root, clean)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", errors.New("invalid package coordinate")
	}
	return clean, nil
}

func (r *Repo) packageDir(namespace, name string) (string, error) {
	if err := scope.ValidateNamespace(namespace); err != nil {
		return "", err
	}
	if err := scope.ValidateName(name); err != nil {
		return "", err
	}
	clean := filepath.Clean(filepath.Join(r.root, filepath.FromSlash(namespace), name))
	rel, err := filepath.Rel(r.root, clean)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", errors.New("invalid package coordinate")
	}
	return clean, nil
}

// validateTar streams the tarball into sink while rejecting anything that
// could escape an extraction root or confuse later readers. It returns the
// SHA-256 of the exact bytes persisted. One TeeReader feeds a MultiWriter so
// the source is traversed exactly once.
func validateTar(reader io.Reader, sink io.Writer) (string, error) {
	hasher := sha256.New()
	tee := io.TeeReader(reader, io.MultiWriter(hasher, sink))
	tarReader := tar.NewReader(tee)
	entries := 0
	for {
		header, err := tarReader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", ErrInvalidTar
		}
		entries++
		if header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeDir {
			return "", ErrInvalidTar
		}
		name := path.Clean(header.Name)
		if name == "." || path.IsAbs(header.Name) || strings.HasPrefix(name, "../") || name == ".." {
			return "", ErrInvalidTar
		}
		if header.Linkname != "" {
			return "", ErrInvalidTar
		}
		// Only regular files carry payload in a tar stream. Directory
		// entries have no data; draining them would consume the following
		// entry's header blocks through the TeeWriter and corrupt the
		// persisted copy. Files are drained fully so tar.Next() never
		// skips unread tail bytes.
		if header.Typeflag == tar.TypeReg {
			if _, err := io.Copy(io.Discard, tarReader); err != nil {
				return "", ErrInvalidTar
			}
		}
	}
	if entries == 0 {
		return "", ErrInvalidTar
	}
	// tar.Reader stops at the logical end-of-archive marker. Real tarballs
	// (e.g. GNU tar) append zero-padding blocks after it; those bytes never
	// pass through the TeeReader on their own, so they would be missing from
	// the persisted copy. Drain the remainder of the underlying stream to
	// physical EOF so the stored file is byte-complete.
	if _, err := io.Copy(io.Discard, tee); err != nil {
		return "", ErrInvalidTar
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

// Publish stores a new package version. The body must be a valid tar stream.
func (r *Repo) Publish(namespace, name, version string, body io.Reader) (string, error) {
	dir, err := r.versionDir(namespace, name, version)
	if err != nil {
		return "", err
	}

	unlock, err := lock.Acquire(r.lockPath)
	if err != nil {
		return "", err
	}
	defer unlock.Release()

	if _, err := os.Stat(dir); err == nil {
		return "", ErrVersionExists
	}

	tmpDir, err := os.MkdirTemp(r.root, ".publish-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmpDir)

	tmpTar := filepath.Join(tmpDir, tarFile)
	file, err := os.OpenFile(tmpTar, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	checksum, err := validateTar(body, file)
	closeErr := file.Close()
	if err != nil {
		return "", err
	}
	if closeErr != nil {
		return "", closeErr
	}
	if err := os.WriteFile(filepath.Join(tmpDir, sha256File), []byte(checksum+"  "+tarFile+"\n"), 0o600); err != nil {
		return "", err
	}

	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return "", err
	}
	if err := os.Rename(tmpDir, dir); err != nil {
		return "", err
	}
	return checksum, nil
}

// Open returns a reader over a stored tarball plus its recorded checksum.
func (r *Repo) Open(namespace, name, version string) (*os.File, string, error) {
	dir, err := r.versionDir(namespace, name, version)
	if err != nil {
		return nil, "", err
	}
	if _, err := os.Stat(filepath.Join(dir, yankMarker)); err == nil {
		return nil, "", ErrYanked
	}
	checksumData, err := os.ReadFile(filepath.Join(dir, sha256File))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, "", ErrNotFound
		}
		return nil, "", err
	}
	checksum := strings.Fields(string(checksumData))
	if len(checksum) == 0 {
		return nil, "", errors.New("corrupt checksum file")
	}
	file, err := os.Open(filepath.Join(dir, tarFile))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, "", ErrNotFound
		}
		return nil, "", err
	}
	return file, checksum[0], nil
}

// Revoke marks a version as yanked. Repeated revokes stay successful.
func (r *Repo) Revoke(namespace, name, version string) error {
	dir, err := r.versionDir(namespace, name, version)
	if err != nil {
		return err
	}
	unlock, err := lock.Acquire(r.lockPath)
	if err != nil {
		return err
	}
	defer unlock.Release()

	if _, err := os.Stat(dir); err != nil {
		if os.IsNotExist(err) {
			return ErrNotFound
		}
		return err
	}
	marker, err := os.OpenFile(filepath.Join(dir, yankMarker), os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = marker.WriteString(time.Now().UTC().Format(time.RFC3339Nano) + "\n")
	closeErr := marker.Close()
	if err != nil {
		return err
	}
	return closeErr
}

// VersionInfo describes one stored version.
type VersionInfo struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
	Yanked  bool   `json:"yanked"`
}

// Versions lists the versions of a package without revealing anything about
// sibling namespaces: only the directory of namespace/name is read.
func (r *Repo) Versions(namespace, name string) ([]VersionInfo, error) {
	dir, err := r.packageDir(namespace, name)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	var versions []VersionInfo
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		version := entry.Name()
		if err := scope.ValidateVersion(version); err != nil {
			continue
		}
		info := VersionInfo{Version: version}
		if data, err := os.ReadFile(filepath.Join(dir, version, sha256File)); err == nil {
			fields := strings.Fields(string(data))
			if len(fields) > 0 {
				info.SHA256 = fields[0]
			}
		}
		if _, err := os.Stat(filepath.Join(dir, version, yankMarker)); err == nil {
			info.Yanked = true
		}
		versions = append(versions, info)
	}
	sort.Slice(versions, func(i, j int) bool { return versions[i].Version < versions[j].Version })
	return versions, nil
}
