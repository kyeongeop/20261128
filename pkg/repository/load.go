package repository

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// LoadDirectory loads all package versions from a directory laid out as
// <root>/<package>/<version>/<files...>. Package and version segments may not
// contain slashes. Symlinks and special files are rejected.
func LoadDirectory(root string, opts ...Option) (*Repository, error) {
	r := NewRepository(opts...)
	if err := r.AddDirectory(root); err != nil {
		return nil, err
	}
	return r, nil
}

// AddDirectory adds package versions from a directory to an existing
// repository.
func (r *Repository) AddDirectory(root string) error {
	info, err := os.Stat(root)
	if err != nil {
		return fmt.Errorf("stat package directory: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("package directory %q is not a directory", root)
	}

	type versionBuild struct {
		version Version
		modTime int64
	}
	versions := make(map[string]*versionBuild)

	err = filepath.WalkDir(root, func(filePath string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("package file %q is not a regular file", filePath)
		}
		rel, err := filepath.Rel(root, filePath)
		if err != nil {
			return err
		}
		parts := strings.Split(filepath.ToSlash(rel), "/")
		if len(parts) < 3 || parts[0] == "" || parts[1] == "" {
			return fmt.Errorf("package file %q must be under <package>/<version>/", filePath)
		}
		if strings.Contains(parts[0], "\\") || strings.Contains(parts[1], "\\") {
			return fmt.Errorf("package and version names may not contain backslashes")
		}
		archivePath := path.Join(parts[2:]...)
		if !safeArchivePath(archivePath) {
			return fmt.Errorf("unsafe package file path %q", archivePath)
		}
		fileInfo, err := entry.Info()
		if err != nil {
			return err
		}
		data, err := os.ReadFile(filePath)
		if err != nil {
			return err
		}
		key := versionKey(parts[0], parts[1])
		build := versions[key]
		if build == nil {
			build = &versionBuild{version: Version{Package: parts[0], Version: parts[1]}}
			versions[key] = build
		}
		build.version.Files = append(build.version.Files, File{
			Path: archivePath,
			Mode: int64(fileInfo.Mode().Perm()),
			Data: data,
		})
		if mod := fileInfo.ModTime().UnixNano(); mod > build.modTime {
			build.modTime = mod
			build.version.CreatedAt = fileInfo.ModTime().UTC()
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("load package directory: %w", err)
	}

	for _, build := range versions {
		sort.Slice(build.version.Files, func(i, j int) bool {
			return build.version.Files[i].Path < build.version.Files[j].Path
		})
		if err := r.AddVersion(build.version); err != nil {
			return err
		}
	}
	return nil
}
