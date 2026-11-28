package pkstore

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func makeTar(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, content := range files {
		header := &tar.Header{Name: name, Mode: 0o644, Size: int64(len(content))}
		if err := tw.WriteHeader(header); err != nil {
			t.Fatalf("tar header: %v", err)
		}
		if _, err := io.WriteString(tw, content); err != nil {
			t.Fatalf("tar body: %v", err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar close: %v", err)
	}
	return buf.Bytes()
}

func TestSaveValidatesTarAndHashesBlob(t *testing.T) {
	store, err := New(t.TempDir())
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	blob := makeTar(t, map[string]string{"bin/app": "payload"})

	meta, err := store.Save("widget", "1.0.0", "rel-1", "alice", bytes.NewReader(blob))
	if err != nil {
		t.Fatalf("save: %v", err)
	}
	sum := sha256.Sum256(blob)
	if meta.SHA256 != hex.EncodeToString(sum[:]) || meta.State != StateUploaded {
		t.Fatalf("meta wrong: %+v", meta)
	}

	file, gotMeta, err := store.OpenBlob("widget", "1.0.0")
	if err != nil {
		t.Fatalf("open blob: %v", err)
	}
	defer file.Close()
	body, _ := io.ReadAll(file)
	if !bytes.Equal(body, blob) || gotMeta.ReleaseID != "rel-1" {
		t.Fatal("stored blob differs from upload")
	}
}

func TestSaveRejectsInvalidAndEmptyTar(t *testing.T) {
	store, _ := New(t.TempDir())

	if _, err := store.Save("bad", "1", "rel", "u", strings.NewReader("not a tar")); !errors.Is(err, ErrInvalidTar) {
		t.Fatalf("expected ErrInvalidTar, got %v", err)
	}
	empty := makeTar(t, map[string]string{})
	if _, err := store.Save("empty", "1", "rel", "u", bytes.NewReader(empty)); !errors.Is(err, ErrInvalidTar) {
		t.Fatalf("expected empty archive error, got %v", err)
	}
	if _, err := store.Save("../evil", "1", "rel", "u", bytes.NewReader(makeTar(t, map[string]string{"a": "b"}))); err == nil {
		t.Fatal("unsafe package name must be rejected")
	}
	if _, err := store.Get("missing", "1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	entries, _ := os.ReadDir(filepath.Join(store.root, "blobs"))
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".tmp") {
			t.Fatal("failed upload must not leave a temp blob")
		}
	}
}

func TestStateTransitionsAndList(t *testing.T) {
	store, _ := New(t.TempDir())
	blob := makeTar(t, map[string]string{"f": "v"})
	if _, err := store.Save("widget", "1.0.0", "rel-1", "alice", bytes.NewReader(blob)); err != nil {
		t.Fatalf("save: %v", err)
	}

	meta, err := store.SetState("widget", "1.0.0", StateQuarantined)
	if err != nil || meta.State != StateQuarantined {
		t.Fatalf("quarantine failed: %+v err=%v", meta, err)
	}
	reloaded, err := store.Get("widget", "1.0.0")
	if err != nil || reloaded.State != StateQuarantined {
		t.Fatalf("state not persisted: %+v err=%v", reloaded, err)
	}

	listed, err := store.List()
	if err != nil || len(listed) != 1 || listed[0].Package != "widget" {
		t.Fatalf("list failed: %+v err=%v", listed, err)
	}
}
