package cleanup

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// DirectoryMarkerFile can live inside a shared directory. Its contents are
// the directory's stable resource ID, which lets the cleaner follow a move
// even when the parent directory changes.
const DirectoryMarkerFile = ".teamfiles-id"

type inspectInput struct {
	root        string
	permissions []Permission
	users       []User
	resources   []Resource
}

type directoryIndex struct {
	byID   map[string]string
	byBase map[string][]string
}

func inspect(input inspectInput) ([]PreviewItem, PreviewSummary, error) {
	root, err := filepath.Abs(input.root)
	if err != nil {
		return nil, PreviewSummary{}, fmt.Errorf("resolve root: %w", err)
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return nil, PreviewSummary{}, fmt.Errorf("resolve root symlinks: %w", err)
	}
	info, err := os.Stat(root)
	if err != nil {
		return nil, PreviewSummary{}, fmt.Errorf("stat root: %w", err)
	}
	if !info.IsDir() {
		return nil, PreviewSummary{}, fmt.Errorf("root is not a directory")
	}

	index, err := scanDirectories(root)
	if err != nil {
		return nil, PreviewSummary{}, err
	}
	users := make(map[string]User, len(input.users))
	for _, user := range input.users {
		users[user.ID] = user
	}
	resources := make(map[string]Resource, len(input.resources))
	for _, resource := range input.resources {
		resources[resource.ID] = resource
	}

	items := make([]PreviewItem, 0, len(input.permissions))
	var summary PreviewSummary
	for _, permission := range input.permissions {
		item := classify(root, permission, users, resources, index)
		items = append(items, item)
		switch item.Category {
		case CategoryFileDeleted:
			summary.FileDeleted++
		case CategoryDirectoryMoved:
			summary.DirectoryMoved++
		case CategoryUserDisabled:
			summary.UserDisabled++
		case CategoryValid:
			summary.Valid++
		}
	}
	return items, summary, nil
}

func scanDirectories(root string) (directoryIndex, error) {
	index := directoryIndex{
		byID:   make(map[string]string),
		byBase: make(map[string][]string),
	}
	err := filepath.WalkDir(root, func(current string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !entry.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, current)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == "." {
			return nil
		}
		index.byBase[path.Base(rel)] = append(index.byBase[path.Base(rel)], rel)

		marker := filepath.Join(current, DirectoryMarkerFile)
		markerInfo, err := os.Lstat(marker)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return fmt.Errorf("stat directory marker %q: %w", marker, err)
		}
		if !markerInfo.Mode().IsRegular() {
			return fmt.Errorf("directory marker %q is not a regular file", marker)
		}
		data, err := os.ReadFile(marker)
		if err != nil {
			return fmt.Errorf("read directory marker %q: %w", marker, err)
		}
		id := strings.TrimSpace(string(data))
		if id == "" {
			return nil
		}
		if previous, exists := index.byID[id]; exists && previous != rel {
			return fmt.Errorf("duplicate directory resource ID %q at %q and %q", id, previous, rel)
		}
		index.byID[id] = rel
		return nil
	})
	if err != nil {
		return directoryIndex{}, fmt.Errorf("scan shared root: %w", err)
	}
	return index, nil
}

func classify(root string, permission Permission, users map[string]User, resources map[string]Resource, index directoryIndex) PreviewItem {
	item := PreviewItem{
		PermissionID: permission.ID,
		UserID:       permission.UserID,
		ResourceID:   permission.ResourceID,
		Kind:         permission.Kind,
		OldPath:      normalizePermissionPath(permission.Path),
	}

	user, exists := users[permission.UserID]
	if !exists {
		item.Category = CategoryUserDisabled
		item.Action = ActionDeletePermission
		item.Reason = "user does not exist"
		return item
	}
	if !user.Status.active() {
		item.Category = CategoryUserDisabled
		item.Action = ActionDeletePermission
		item.Reason = "user is disabled"
		return item
	}

	relative, ok := validRelativePath(permission.Path)
	if !ok {
		item.Category = CategoryFileDeleted
		item.Action = ActionDeletePermission
		item.Reason = "permission path is invalid"
		return item
	}
	item.OldPath = relative

	kind := permission.Kind
	if !kind.valid() {
		kind = detectKind(root, relative)
		item.Kind = kind
	}
	if kind == "" {
		item.Category = CategoryFileDeleted
		item.Action = ActionDeletePermission
		item.Reason = "resource no longer exists"
		return item
	}

	if kind == KindDirectory && permission.ResourceID != "" {
		if newPath, reason := findMovedDirectory(root, permission, resources, index); newPath != "" && newPath != relative {
			item.Category = CategoryDirectoryMoved
			item.Action = ActionMovePermission
			item.NewPath = newPath
			item.Reason = reason
			return item
		}
	}

	targetInfo, statErr := lstatWithin(root, relative)
	if statErr == nil {
		if kindMatches(targetInfo, kind) {
			item.Category = CategoryValid
			item.Action = ActionNone
			item.Reason = "resource exists and user is active"
			return item
		}
		item.Category = CategoryFileDeleted
		item.Action = ActionDeletePermission
		item.Reason = "resource type no longer matches the permission"
		return item
	}
	if !os.IsNotExist(statErr) {
		item.Category = CategoryFileDeleted
		item.Action = ActionDeletePermission
		item.Reason = fmt.Sprintf("cannot inspect resource: %v", statErr)
		return item
	}

	if kind == KindDirectory {
		if newPath, reason := findMovedDirectory(root, permission, resources, index); newPath != "" {
			item.Category = CategoryDirectoryMoved
			item.Action = ActionMovePermission
			item.NewPath = newPath
			item.Reason = reason
			return item
		}
	}

	item.Category = CategoryFileDeleted
	item.Action = ActionDeletePermission
	item.Reason = "resource no longer exists"
	return item
}

func findMovedDirectory(root string, permission Permission, resources map[string]Resource, index directoryIndex) (string, string) {
	if permission.ResourceID != "" {
		if resource, ok := resources[permission.ResourceID]; ok && (resource.Kind == KindDirectory || resource.Kind == "") {
			if newPath, ok := validRelativePath(resource.Path); ok && newPath != normalizePermissionPath(permission.Path) {
				if directoryExists(root, newPath) {
					return newPath, "resource catalog points to a new directory path"
				}
			}
		}
		if newPath, ok := index.byID[permission.ResourceID]; ok {
			return newPath, "directory identity marker was found at a new path"
		}
	}

	oldPath, ok := validRelativePath(permission.Path)
	if !ok {
		return "", ""
	}
	candidates := index.byBase[path.Base(oldPath)]
	if len(candidates) != 1 || candidates[0] == oldPath {
		return "", ""
	}
	return candidates[0], "a unique directory with the same name was found at a new path"
}

func directoryExists(root, relative string) bool {
	info, err := lstatWithin(root, relative)
	return err == nil && info.IsDir()
}

func detectKind(root, relative string) PermissionKind {
	info, err := lstatWithin(root, relative)
	if err != nil {
		return ""
	}
	switch {
	case info.IsDir():
		return KindDirectory
	case info.Mode().IsRegular():
		return KindFile
	default:
		return ""
	}
}

func lstatWithin(root, relative string) (os.FileInfo, error) {
	current := root
	parts := strings.Split(relative, "/")
	var result os.FileInfo
	for index, part := range parts {
		current = filepath.Join(current, filepath.FromSlash(part))
		info, err := os.Lstat(current)
		if err != nil {
			return nil, err
		}
		if index < len(parts)-1 {
			if info.Mode()&os.ModeSymlink != 0 {
				return nil, fmt.Errorf("path %q traverses a symbolic link", relative)
			}
			if !info.IsDir() {
				return nil, fmt.Errorf("path %q traverses a non-directory", relative)
			}
		}
		result = info
	}
	return result, nil
}

func kindMatches(info os.FileInfo, kind PermissionKind) bool {
	switch kind {
	case KindFile:
		return info.Mode().IsRegular()
	case KindDirectory:
		return info.IsDir()
	default:
		return false
	}
}

func normalizePermissionPath(value string) string {
	normalized, ok := validRelativePath(value)
	if !ok {
		return strings.TrimSpace(value)
	}
	return normalized
}

func validRelativePath(value string) (string, bool) {
	if strings.TrimSpace(value) == "" {
		return "", false
	}
	value = filepath.FromSlash(strings.TrimSpace(value))
	if filepath.IsAbs(value) || filepath.VolumeName(value) != "" {
		return "", false
	}
	cleaned := filepath.Clean(value)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) {
		return "", false
	}
	return filepath.ToSlash(cleaned), true
}
