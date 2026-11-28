package repo

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"
)

func makeTar(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := tar.NewWriter(&buffer)
	for name, body := range entries {
		header := &tar.Header{Name: name, Mode: 0o600, Size: int64(len(body)), Typeflag: tar.TypeReg}
		if err := writer.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func TestPublishOpenListRevoke(t *testing.T) {
	packages, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	archive := makeTar(t, map[string]string{"pkg/file.txt": "hello"})
	wantSum := sha256.Sum256(archive)

	checksum, err := packages.Publish("acme/team-a", "lib-foo", "1.0.0", bytes.NewReader(archive))
	if err != nil {
		t.Fatal(err)
	}
	if checksum != hex.EncodeToString(wantSum[:]) {
		t.Fatalf("checksum mismatch: %s", checksum)
	}
	if _, err := packages.Publish("acme/team-a", "lib-foo", "1.0.0", bytes.NewReader(archive)); !errors.Is(err, ErrVersionExists) {
		t.Fatalf("expected ErrVersionExists, got %v", err)
	}

	file, storedSum, err := packages.Open("acme/team-a", "lib-foo", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(file)
	file.Close()
	if !bytes.Equal(body, archive) || storedSum != checksum {
		t.Fatal("stored tarball round trip failed")
	}

	versions, err := packages.Versions("acme/team-a", "lib-foo")
	if err != nil || len(versions) != 1 || versions[0].Version != "1.0.0" || versions[0].Yanked {
		t.Fatalf("versions wrong: %+v %v", versions, err)
	}

	if err := packages.Revoke("acme/team-a", "lib-foo", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := packages.Open("acme/team-a", "lib-foo", "1.0.0"); !errors.Is(err, ErrYanked) {
		t.Fatalf("expected ErrYanked, got %v", err)
	}
	versions, _ = packages.Versions("acme/team-a", "lib-foo")
	if !versions[0].Yanked {
		t.Fatal("version should be marked yanked")
	}
	if err := packages.Revoke("acme/team-a", "lib-foo", "9.9.9"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestRejectsUnsafeTar(t *testing.T) {
	packages, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	t.Run("path traversal", func(t *testing.T) {
		archive := makeTar(t, map[string]string{"../escape.txt": "x"})
		if _, err := packages.Publish("ns", "pkg", "1.0.0", bytes.NewReader(archive)); !errors.Is(err, ErrInvalidTar) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("absolute path", func(t *testing.T) {
		archive := makeTar(t, map[string]string{"/etc/passwd": "x"})
		if _, err := packages.Publish("ns", "pkg", "1.0.0", bytes.NewReader(archive)); !errors.Is(err, ErrInvalidTar) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("empty archive", func(t *testing.T) {
		if _, err := packages.Publish("ns", "pkg", "1.0.0", strings.NewReader("")); !errors.Is(err, ErrInvalidTar) {
			t.Fatalf("got %v", err)
		}
	})
}

func TestLargeTarballRoundTrip(t *testing.T) {
	packages, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// A payload larger than one tar read chunk exercises every stream pass.
	payload := bytes.Repeat([]byte("abcdefghij"), 20000) // 200 KiB
	var buffer bytes.Buffer
	writer := tar.NewWriter(&buffer)
	header := &tar.Header{Name: "pkg/big.bin", Mode: 0o600, Size: int64(len(payload)), Typeflag: tar.TypeReg}
	if err := writer.WriteHeader(header); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	uploaded := buffer.Bytes()

	if _, err := packages.Publish("ns", "big", "1.0.0", bytes.NewReader(uploaded)); err != nil {
		t.Fatal(err)
	}
	file, _, err := packages.Open("ns", "big", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	stored, err := io.ReadAll(file)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(stored, uploaded) {
		t.Fatalf("truncated or altered: uploaded %d stored %d", len(uploaded), len(stored))
	}
}

func TestTarWithDirectoryEntryRoundTrip(t *testing.T) {
	packages, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var buffer bytes.Buffer
	writer := tar.NewWriter(&buffer)
	// GNU tar emits a directory header before the file it contains; this is
	// the ordering that previously truncated the persisted stream.
	if err := writer.WriteHeader(&tar.Header{Name: "pkg/", Mode: 0o700, Typeflag: tar.TypeDir}); err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("0123456789"), 30000) // 300 KiB
	if err := writer.WriteHeader(&tar.Header{Name: "pkg/big.bin", Mode: 0o600, Size: int64(len(payload)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	uploaded := buffer.Bytes()
	// Simulate GNU tar appending zero-padding blocks beyond the logical
	// end-of-archive marker; the stored copy must keep every byte.
	uploaded = append(uploaded, make([]byte, 5120)...)

	if _, err := packages.Publish("ns", "dirpkg", "1.0.0", bytes.NewReader(uploaded)); err != nil {
		t.Fatal(err)
	}
	file, _, err := packages.Open("ns", "dirpkg", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	stored, err := io.ReadAll(file)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(stored, uploaded) {
		t.Fatalf("directory-entry tar truncated: uploaded %d stored %d", len(uploaded), len(stored))
	}
}

func TestRejectsBadCoordinates(t *testing.T) {
	packages, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	archive := makeTar(t, map[string]string{"f": "x"})
	bad := []struct {
		namespace, name, version string
	}{
		{"../ns", "pkg", "1.0.0"},
		{"ns", "../pkg", "1.0.0"},
		{"ns", "pkg", "../1.0.0"},
		{"ns", "pkg", "1/0/0"},
	}
	for _, tc := range bad {
		if _, err := packages.Publish(tc.namespace, tc.name, tc.version, bytes.NewReader(archive)); err == nil {
			t.Fatalf("expected rejection for %+v", tc)
		}
	}
}
