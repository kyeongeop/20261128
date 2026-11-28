package pki

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

type File struct {
	Path string
	Data []byte
	Mode os.FileMode
}

func WriteAtomic(path string, data []byte, mode os.FileMode) error {
	return ReplaceFiles(File{Path: path, Data: data, Mode: mode})
}

func ReplaceFiles(files ...File) error {
	if len(files) == 0 {
		return nil
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })

	type staged struct {
		file File
		tmp  string
	}
	original := make(map[string][]byte, len(files))
	stagedFiles := make([]staged, 0, len(files))

	cleanup := func() {
		for _, s := range stagedFiles {
			_ = os.Remove(s.tmp)
		}
	}
	defer cleanup()

	for _, file := range files {
		if file.Mode == 0 {
			file.Mode = 0o644
		}
		if err := os.MkdirAll(filepath.Dir(file.Path), 0o755); err != nil {
			return fmt.Errorf("create directory for %s: %w", file.Path, err)
		}
		if old, err := os.ReadFile(file.Path); err == nil {
			original[file.Path] = old
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("read existing %s: %w", file.Path, err)
		}
		tmp, err := os.CreateTemp(filepath.Dir(file.Path), "."+filepath.Base(file.Path)+".tmp-*")
		if err != nil {
			return fmt.Errorf("stage %s: %w", file.Path, err)
		}
		stagedFiles = append(stagedFiles, staged{file: file, tmp: tmp.Name()})
		if err := tmp.Chmod(file.Mode); err != nil {
			tmp.Close()
			return fmt.Errorf("chmod staged %s: %w", file.Path, err)
		}
		if _, err := tmp.Write(file.Data); err != nil {
			tmp.Close()
			return fmt.Errorf("write staged %s: %w", file.Path, err)
		}
		if err := tmp.Sync(); err != nil {
			tmp.Close()
			return fmt.Errorf("sync staged %s: %w", file.Path, err)
		}
		if err := tmp.Close(); err != nil {
			return fmt.Errorf("close staged %s: %w", file.Path, err)
		}
	}

	replaced := make([]staged, 0, len(stagedFiles))
	for _, s := range stagedFiles {
		if err := os.Rename(s.tmp, s.file.Path); err != nil {
			for _, done := range replaced {
				if old, ok := original[done.file.Path]; ok {
					_ = WriteAtomic(done.file.Path, old, done.file.Mode)
				} else {
					_ = os.Remove(done.file.Path)
				}
			}
			return fmt.Errorf("replace %s: %w", s.file.Path, err)
		}
		replaced = append(replaced, s)
	}
	for _, s := range stagedFiles {
		syncDir(filepath.Dir(s.file.Path))
	}
	return nil
}

func syncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	defer d.Close()
	_ = d.Sync()
}
