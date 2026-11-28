package repository

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func TestInspectArchiveRecordsDigests(t *testing.T) {
	content := []byte("package payload")
	data := tarWithEntries(t,
		tarEntry{name: "bin/tool", body: content, mode: 0o755},
		tarEntry{name: "share/", typeflag: tar.TypeDir},
	)

	evidence, err := InspectArchive(data)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	if evidence.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("archive digest = %s", evidence.SHA256)
	}
	if evidence.Size != int64(len(data)) || len(evidence.Files) != 2 {
		t.Fatalf("unexpected evidence: %+v", evidence)
	}
	if evidence.Files[0].Path != "bin/tool" ||
		evidence.Files[0].Type != "file" ||
		evidence.Files[0].Mode != 0o755 ||
		evidence.Files[0].Size != int64(len(content)) ||
		evidence.Files[0].SHA256 != hexSHA256(content) {
		t.Fatalf("unexpected file evidence: %+v", evidence.Files[0])
	}
	if evidence.Files[1].Type != "directory" {
		t.Fatalf("directory evidence = %+v", evidence.Files[1])
	}
}

func TestInspectArchiveRejectsUnsafeOrNonRegularEntries(t *testing.T) {
	tests := []struct {
		name    string
		entries []tarEntry
	}{
		{
			name:    "parent traversal",
			entries: []tarEntry{{name: "../escape", body: []byte("x")}},
		},
		{
			name:    "absolute path",
			entries: []tarEntry{{name: "/etc/passwd", body: []byte("x")}},
		},
		{
			name:    "backslash path",
			entries: []tarEntry{{name: `dir\file`, body: []byte("x")}},
		},
		{
			name: "duplicate path",
			entries: []tarEntry{
				{name: "bin/tool", body: []byte("first")},
				{name: "bin/tool", body: []byte("second")},
			},
		},
		{
			name:    "symlink",
			entries: []tarEntry{{name: "link", typeflag: tar.TypeSymlink, linkname: "/etc/passwd"}},
		},
		{
			name:    "directory only",
			entries: []tarEntry{{name: "empty/", typeflag: tar.TypeDir}},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := InspectArchive(tarWithEntries(t, test.entries...))
			if ErrorCodeOf(err) != CodeInvalidArchive {
				t.Fatalf("error = %v, want %s", err, CodeInvalidArchive)
			}
		})
	}
}

func TestInspectArchiveRejectsEmptyInput(t *testing.T) {
	_, err := InspectArchive(nil)
	if ErrorCodeOf(err) != CodeInvalidArchive {
		t.Fatalf("error = %v, want %s", err, CodeInvalidArchive)
	}
}

type tarEntry struct {
	name     string
	body     []byte
	mode     int64
	typeflag byte
	linkname string
}

func tarWithEntries(t *testing.T, entries ...tarEntry) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := tar.NewWriter(&buffer)
	for _, entry := range entries {
		typeflag := entry.typeflag
		if typeflag == 0 {
			typeflag = tar.TypeReg
		}
		header := &tar.Header{
			Name:     entry.name,
			Mode:     entry.mode,
			Size:     int64(len(entry.body)),
			Typeflag: typeflag,
			Linkname: entry.linkname,
		}
		if typeflag == tar.TypeDir {
			header.Size = 0
		}
		if err := writer.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if header.Size > 0 {
			if _, err := writer.Write(entry.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func hexSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
