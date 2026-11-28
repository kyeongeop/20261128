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

func InspectArchive(data []byte) (ArchiveEvidence, error) {
	if len(data) == 0 {
		return ArchiveEvidence{}, NewError(CodeInvalidArchive, "archive is empty")
	}
	if int64(len(data)) > MaxArchiveSize {
		return ArchiveEvidence{}, NewError(CodeArchiveTooLarge, "archive exceeds the 64 MiB limit")
	}

	evidence := ArchiveEvidence{
		SHA256: sha256Hex(data),
		Size:   int64(len(data)),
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
			return ArchiveEvidence{}, NewError(CodeInvalidArchive, "read tar archive: "+err.Error())
		}

		entry, err := inspectTarEntry(reader, header)
		if err != nil {
			return ArchiveEvidence{}, err
		}
		if _, exists := seen[entry.Path]; exists {
			return ArchiveEvidence{}, NewError(CodeInvalidArchive, "duplicate archive path: "+entry.Path)
		}
		if entry.Type == "file" {
			regularFiles++
		}
		seen[entry.Path] = struct{}{}
		evidence.Files = append(evidence.Files, entry)
	}

	if regularFiles == 0 {
		return ArchiveEvidence{}, NewError(CodeInvalidArchive, "archive contains no regular files")
	}
	return evidence, nil
}

func inspectTarEntry(reader io.Reader, header *tar.Header) (FileEvidence, error) {
	cleanName, err := cleanArchivePath(header.Name)
	if err != nil {
		return FileEvidence{}, err
	}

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
	if name == "" || strings.ContainsRune(name, '\x00') || strings.Contains(name, "\\") {
		return "", NewError(CodeInvalidArchive, "archive contains an unsafe path")
	}

	trimmed := strings.TrimSuffix(name, "/")
	cleanName := path.Clean(trimmed)
	if trimmed == "" || cleanName == "." || path.IsAbs(cleanName) ||
		cleanName == ".." || strings.HasPrefix(cleanName, "../") ||
		cleanName != trimmed {
		return "", NewError(CodeInvalidArchive, "archive contains an unsafe path: "+name)
	}
	return cleanName, nil
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
