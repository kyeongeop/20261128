package repository

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
)

const MaxArchiveSize int64 = 64 << 20

// InspectArchive validates a package tar and records the digest of the whole
// archive plus every regular file. The archive digest is the artifact digest
// that a provenance subject must match.
func InspectArchive(data []byte) (ArtifactEvidence, error) {
	if len(data) == 0 {
		return ArtifactEvidence{}, NewError(CodeInvalidArchive, "archive is empty")
	}
	if int64(len(data)) > MaxArchiveSize {
		return ArtifactEvidence{}, NewError(CodeArchiveTooLarge, "archive exceeds the 64 MiB limit")
	}

	evidence := ArtifactEvidence{
		Size:   int64(len(data)),
		SHA256: SHA256Hex(data),
		Files:  make([]FileEvidence, 0),
	}
	seen := make(map[string]struct{})
	regularFiles := 0
	reader := tar.NewReader(bytes.NewReader(data))

	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return ArtifactEvidence{}, NewError(CodeInvalidArchive, "read tar archive: "+err.Error())
		}

		cleanName, err := cleanArchivePath(header.Name)
		if err != nil {
			return ArtifactEvidence{}, err
		}
		if cleanName == "" {
			if header.Typeflag != tar.TypeDir {
				return ArtifactEvidence{}, NewError(CodeInvalidArchive,
					"archive contains an entry with an empty path")
			}
			continue
		}

		entry, err := inspectTarEntry(reader, header, cleanName)
		if err != nil {
			return ArtifactEvidence{}, err
		}
		if _, exists := seen[entry.Path]; exists {
			return ArtifactEvidence{}, NewError(CodeInvalidArchive, "duplicate archive path: "+entry.Path)
		}
		if entry.Type == "file" {
			regularFiles++
		}
		seen[entry.Path] = struct{}{}
		evidence.Files = append(evidence.Files, entry)
	}

	if regularFiles == 0 {
		return ArtifactEvidence{}, NewError(CodeInvalidArchive, "archive contains no regular files")
	}
	return evidence, nil
}

func inspectTarEntry(reader io.Reader, header *tar.Header, cleanName string) (FileEvidence, error) {
	entry := FileEvidence{
		Path: cleanName,
		Mode: header.Mode,
		Size: header.Size,
	}
	switch header.Typeflag {
	case tar.TypeReg, tar.TypeRegA:
		entry.Type = "file"
		hash := sha256.New()
		written, err := io.Copy(hash, reader)
		if err != nil {
			return FileEvidence{}, NewError(CodeInvalidArchive, "read "+cleanName+": "+err.Error())
		}
		if written != header.Size {
			return FileEvidence{}, NewError(CodeInvalidArchive,
				fmt.Sprintf("unexpected size for %s: got %d, want %d", cleanName, written, header.Size))
		}
		entry.Size = written
		entry.SHA256 = hex.EncodeToString(hash.Sum(nil))
	case tar.TypeDir:
		entry.Type = "directory"
		entry.Size = 0
	default:
		return FileEvidence{}, NewError(CodeInvalidArchive,
			fmt.Sprintf("unsupported tar entry type %q for %s", header.Typeflag, cleanName))
	}
	return entry, nil
}

func cleanArchivePath(name string) (string, error) {
	if name == "" || strings.ContainsRune(name, '\x00') || strings.Contains(name, `\`) {
		return "", NewError(CodeInvalidArchive, "archive contains an unsafe path")
	}
	if path.IsAbs(name) {
		return "", NewError(CodeInvalidArchive, "archive contains an unsafe path: "+name)
	}

	trimmed := strings.TrimSuffix(name, "/")
	for strings.HasPrefix(trimmed, "./") {
		trimmed = strings.TrimPrefix(trimmed, "./")
	}
	if trimmed == "" || trimmed == "." {
		return "", nil
	}
	for _, segment := range strings.Split(trimmed, "/") {
		if segment == ".." {
			return "", NewError(CodeInvalidArchive, "archive contains an unsafe path: "+name)
		}
	}

	cleanName := path.Clean(trimmed)
	if cleanName == "." {
		return "", nil
	}
	if path.IsAbs(cleanName) || cleanName == ".." || strings.HasPrefix(cleanName, "../") {
		return "", NewError(CodeInvalidArchive, "archive contains an unsafe path: "+name)
	}
	return cleanName, nil
}

func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
