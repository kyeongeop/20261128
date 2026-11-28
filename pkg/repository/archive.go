package repository

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
)

// BuildArchive creates a deterministic, uncompressed tar archive for a version
// and returns both its bytes and SHA-256 digest.
func BuildArchive(v Version) ([]byte, [32]byte, error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	modTime := v.CreatedAt.UTC()

	for _, f := range v.Files {
		if !safeArchivePath(f.Path) {
			return nil, [32]byte{}, fmt.Errorf("%w: unsafe package file path %q", ErrInvalidInput, f.Path)
		}
		hdr := &tar.Header{
			Name:     f.Path,
			Mode:     f.Mode,
			Typeflag: tar.TypeReg,
			Size:     int64(len(f.Data)),
			ModTime:  modTime,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, [32]byte{}, fmt.Errorf("write tar header: %w", err)
		}
		if _, err := io.Copy(tw, bytes.NewReader(f.Data)); err != nil {
			return nil, [32]byte{}, fmt.Errorf("write tar content: %w", err)
		}
	}
	if err := tw.Close(); err != nil {
		return nil, [32]byte{}, fmt.Errorf("close tar archive: %w", err)
	}

	archiveBytes := append([]byte(nil), buf.Bytes()...)
	digest := sha256.Sum256(archiveBytes)
	return archiveBytes, digest, nil
}
