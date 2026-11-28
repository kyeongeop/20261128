package repository

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadDirectory(t *testing.T) {
	clock := newTestClock()
	root := t.TempDir()
	files := map[string]string{
		"demo/1.0.0/README.md":     "hello\n",
		"demo/1.0.0/lib/main.txt":  "library\n",
		"demo/2.0.0/README.md":     "new\n",
		"other/3.1.4/package.json": "{}\n",
	}
	for name, content := range files {
		full := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	repo, err := LoadDirectory(root, WithClock(clock.Now))
	if err != nil {
		t.Fatal(err)
	}
	demo, err := repo.Version("demo", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if len(demo.Files) != 2 || demo.Files[0].Path != "README.md" {
		t.Fatalf("loaded files = %+v", demo.Files)
	}
	if _, err := repo.Version("demo", "2.0.0"); err != nil {
		t.Fatalf("version 2.0.0: %v", err)
	}
	if _, err := repo.Version("other", "3.1.4"); err != nil {
		t.Fatalf("other package: %v", err)
	}
}

func TestLoadDirectoryRejectsLooseFileAndMissingRoot(t *testing.T) {
	if _, err := LoadDirectory(filepath.Join(t.TempDir(), "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing root error = %v", err)
	}

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "loose.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDirectory(root); err == nil {
		t.Fatal("loose file outside <package>/<version>/ was accepted")
	}
}
