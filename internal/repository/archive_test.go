package repository

import (
	"archive/tar"
	"bytes"
	"testing"
	"time"
)

func makeArchive(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := tar.NewWriter(&buffer)
	modTime := time.Unix(1700000000, 0).UTC()
	for name, content := range files {
		header := &tar.Header{
			Name:     name,
			Mode:     0o644,
			Size:     int64(len(content)),
			ModTime:  modTime,
			Typeflag: tar.TypeReg,
		}
		if err := writer.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func TestInspectArchiveRecordsDigests(t *testing.T) {
	data := makeArchive(t, map[string]string{
		"bin/widget": "hello\n",
		"README.md":  "widget\n",
	})
	evidence, err := InspectArchive(data)
	if err != nil {
		t.Fatal(err)
	}
	if evidence.SHA256 != SHA256Hex(data) {
		t.Fatalf("archive digest = %s, want %s", evidence.SHA256, SHA256Hex(data))
	}
	if evidence.Size != int64(len(data)) {
		t.Fatalf("archive size = %d, want %d", evidence.Size, len(data))
	}
	if len(evidence.Files) != 2 {
		t.Fatalf("file count = %d, want 2", len(evidence.Files))
	}
	if len(evidence.SHA256) != 64 {
		t.Fatalf("archive digest is not SHA-256: %q", evidence.SHA256)
	}
	for _, file := range evidence.Files {
		if file.Type != "file" || len(file.SHA256) != 64 {
			t.Fatalf("unexpected file evidence: %+v", file)
		}
	}
}

func TestInspectArchiveRejectsUnsafeEntries(t *testing.T) {
	tests := []struct {
		name string
		data []byte
	}{
		{name: "empty", data: nil},
		{name: "parent path", data: makeArchive(t, map[string]string{"../escape": "x"})},
		{name: "embedded parent path", data: makeArchive(t, map[string]string{"bin/../../escape": "x"})},
		{name: "absolute path", data: makeArchive(t, map[string]string{"/etc/passwd": "x"})},
		{name: "backslash path", data: makeArchive(t, map[string]string{`bin\widget`: "x"})},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := InspectArchive(test.data); err == nil {
				t.Fatal("expected archive to be rejected")
			}
		})
	}
}

func TestInspectArchiveAcceptsDotPrefixedPaths(t *testing.T) {
	data := makeArchive(t, map[string]string{
		"./bin/widget": "hello\n",
		"./README.md":  "widget\n",
	})
	evidence, err := InspectArchive(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(evidence.Files) != 2 {
		t.Fatalf("files = %+v", evidence.Files)
	}
	if evidence.Files[0].Path != "bin/widget" && evidence.Files[1].Path != "bin/widget" {
		t.Fatalf("paths were not normalized: %+v", evidence.Files)
	}
}

func TestInspectArchiveRejectsSymlink(t *testing.T) {
	var buffer bytes.Buffer
	writer := tar.NewWriter(&buffer)
	if err := writer.WriteHeader(&tar.Header{
		Name:     "link",
		Typeflag: tar.TypeSymlink,
		Linkname: "../../etc/passwd",
		Mode:     0o777,
	}); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectArchive(buffer.Bytes()); err == nil {
		t.Fatal("expected symlink archive to be rejected")
	}
}
