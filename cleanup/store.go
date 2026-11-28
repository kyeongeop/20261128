package cleanup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	ErrPermissionNotFound = errors.New("permission not found")
	ErrPermissionChanged  = errors.New("permission changed after preview")
)

// PermissionStore is the mutation boundary used by execution. The default
// implementation is JSONStore; tests can substitute another implementation to
// simulate a failed round.
type PermissionStore interface {
	ListPermissions(context.Context) ([]Permission, error)
	DeletePermission(context.Context, string) error
	MovePermission(context.Context, string, string) error
}

// JSONStore keeps all state in local JSON files. No database is required.
type JSONStore struct {
	PermissionsPath string
	UsersPath       string
	ResourcesPath   string
	StateDir        string
}

func NewJSONStore(permissionsPath, usersPath, resourcesPath, stateDir string) *JSONStore {
	return &JSONStore{
		PermissionsPath: permissionsPath,
		UsersPath:       usersPath,
		ResourcesPath:   resourcesPath,
		StateDir:        stateDir,
	}
}

func (s *JSONStore) ListPermissions(ctx context.Context) ([]Permission, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var permissions []Permission
	if err := readJSONFile(s.PermissionsPath, &permissions); err != nil {
		return nil, fmt.Errorf("read permissions: %w", err)
	}
	return permissions, nil
}

func (s *JSONStore) DeletePermission(ctx context.Context, id string) error {
	return s.mutate(ctx, func(permissions []Permission) ([]Permission, error) {
		for index := range permissions {
			if permissions[index].ID == id {
				return append(permissions[:index], permissions[index+1:]...), nil
			}
		}
		// A retried delete is intentionally idempotent.
		return permissions, nil
	})
}

func (s *JSONStore) MovePermission(ctx context.Context, id, newPath string) error {
	return s.mutate(ctx, func(permissions []Permission) ([]Permission, error) {
		for index := range permissions {
			if permissions[index].ID != id {
				continue
			}
			permissions[index].Path = newPath
			return permissions, nil
		}
		return nil, fmt.Errorf("%w: %s", ErrPermissionNotFound, id)
	})
}

func (s *JSONStore) mutate(ctx context.Context, change func([]Permission) ([]Permission, error)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	permissions, err := s.ListPermissions(ctx)
	if err != nil {
		return err
	}
	permissions, err = change(permissions)
	if err != nil {
		return err
	}
	if err := writeJSONAtomic(s.PermissionsPath, permissions, 0o640); err != nil {
		return fmt.Errorf("write permissions: %w", err)
	}
	return nil
}

func (s *JSONStore) LoadUsers(ctx context.Context) ([]User, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var users []User
	if err := readJSONFile(s.UsersPath, &users); err != nil {
		return nil, fmt.Errorf("read users: %w", err)
	}
	return users, nil
}

func (s *JSONStore) LoadResources(ctx context.Context) ([]Resource, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(s.ResourcesPath) == "" {
		return nil, nil
	}
	var resources []Resource
	if err := readJSONFile(s.ResourcesPath, &resources); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read resources: %w", err)
	}
	return resources, nil
}

func (s *JSONStore) SavePreview(preview Preview) error {
	return writeJSONAtomic(filepath.Join(s.StateDir, "previews", preview.ID+".json"), preview, 0o640)
}

func (s *JSONStore) LoadPreview(id string) (Preview, error) {
	if !safeID(id) {
		return Preview{}, ErrPreviewNotFound
	}
	var preview Preview
	err := readJSONFile(filepath.Join(s.StateDir, "previews", id+".json"), &preview)
	if errors.Is(err, os.ErrNotExist) {
		return Preview{}, ErrPreviewNotFound
	}
	if err != nil {
		return Preview{}, fmt.Errorf("read preview: %w", err)
	}
	return preview, nil
}

func (s *JSONStore) SaveJob(job Job) error {
	return writeJSONAtomic(filepath.Join(s.StateDir, "jobs", job.ID+".json"), job, 0o640)
}

func (s *JSONStore) LoadJob(id string) (Job, error) {
	if !safeID(id) {
		return Job{}, ErrJobNotFound
	}
	var job Job
	err := readJSONFile(filepath.Join(s.StateDir, "jobs", id+".json"), &job)
	if errors.Is(err, os.ErrNotExist) {
		return Job{}, ErrJobNotFound
	}
	if err != nil {
		return Job{}, fmt.Errorf("read job: %w", err)
	}
	return job, nil
}

func (s *JSONStore) SaveManifest(manifest Manifest) error {
	return writeJSONAtomic(filepath.Join(s.StateDir, "manifests", manifest.JobID+".json"), manifest, 0o640)
}

func (s *JSONStore) LoadManifest(jobID string) (Manifest, error) {
	if !safeID(jobID) {
		return Manifest{}, ErrJobNotFound
	}
	var manifest Manifest
	err := readJSONFile(filepath.Join(s.StateDir, "manifests", jobID+".json"), &manifest)
	if errors.Is(err, os.ErrNotExist) {
		return Manifest{}, ErrJobNotFound
	}
	if err != nil {
		return Manifest{}, fmt.Errorf("read manifest: %w", err)
	}
	return manifest, nil
}

func readJSONFile(filename string, target any) error {
	file, err := os.Open(filename)
	if err != nil {
		return err
	}
	defer file.Close()

	decoder := json.NewDecoder(file)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return fmt.Errorf("decode %s: %w", filename, err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return fmt.Errorf("decode %s: multiple JSON values", filename)
		}
		return fmt.Errorf("decode %s: %w", filename, err)
	}
	return nil
}

func writeJSONAtomic(filename string, value any, mode os.FileMode) error {
	dir := filepath.Dir(filename)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	temp, err := os.CreateTemp(dir, "."+filepath.Base(filename)+".tmp-*")
	if err != nil {
		return err
	}
	tempName := temp.Name()
	cleanup := func() {
		temp.Close()
		os.Remove(tempName)
	}

	encoder := json.NewEncoder(temp)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(value); err != nil {
		cleanup()
		return err
	}
	if err := temp.Chmod(mode); err != nil {
		cleanup()
		return err
	}
	if err := temp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := temp.Close(); err != nil {
		os.Remove(tempName)
		return err
	}
	if err := os.Rename(tempName, filename); err != nil {
		os.Remove(tempName)
		return err
	}
	return syncDirectory(dir)
}

func syncDirectory(dir string) error {
	handle, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer handle.Close()
	return handle.Sync()
}

var safeIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

func safeID(id string) bool {
	return safeIDPattern.MatchString(id)
}
