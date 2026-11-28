package guest

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Entry 是访客浏览目录时看到的单个条目。
type Entry struct {
	Name  string    `json:"name"`
	IsDir bool      `json:"is_dir"`
	Size  int64     `json:"size"`
	MTime time.Time `json:"mtime"`
}

// GuestDirectories 返回访客当前真正可访问的授权目录。
func (s *Service) GuestDirectories(invitation *Invitation) []Dir {
	out := make([]Dir, 0, len(invitation.Directories))
	for _, dir := range invitation.Directories {
		if dir.Exists {
			out = append(out, dir)
		}
	}
	return out
}

// Resolve 把访客给出的相对路径解析到根目录内的授权位置。
// 返回相对路径、磁盘绝对路径和对应的授权目录。
func (s *Service) Resolve(invitation *Invitation, relative string) (string, string, *Dir, error) {
	relative = path.Clean("/" + strings.TrimSpace(relative))
	relative = strings.TrimPrefix(relative, "/")
	if relative == "" {
		return "", s.root, nil, nil
	}
	for index := range invitation.Directories {
		authorized := &invitation.Directories[index]
		if relative == authorized.Path || strings.HasPrefix(relative, authorized.Path+"/") {
			absolute := filepath.Join(s.root, filepath.FromSlash(relative))
			if !s.insideRoot(absolute) {
				return "", "", nil, fmt.Errorf("%w: path escapes root", ErrDirectoryNotAllowed)
			}
			if !authorized.Exists {
				return relative, absolute, authorized, ErrDirectoryMissing
			}
			return relative, absolute, authorized, nil
		}
	}
	return "", "", nil, ErrDirectoryNotAllowed
}

// ListDir 列出授权目录内容，并对移动/删除做即时校验。
func (s *Service) ListDir(invitation *Invitation, relative string) (string, []Entry, error) {
	relative, absolute, authorized, err := s.Resolve(invitation, relative)
	if err != nil {
		return "", nil, err
	}
	if authorized == nil {
		return "", nil, ErrDirectoryNotAllowed
	}
	if _, err := os.Stat(absolute); err != nil {
		if os.IsNotExist(err) {
			if syncErr := s.markMissingIfNeeded(invitation, authorized.Path); syncErr != nil {
				return "", nil, syncErr
			}
			return "", nil, ErrDirectoryMissing
		}
		return "", nil, fmt.Errorf("stat directory: %w", err)
	}
	entries, err := os.ReadDir(absolute)
	if err != nil {
		return "", nil, fmt.Errorf("read directory: %w", err)
	}
	items := make([]Entry, 0, len(entries))
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			return "", nil, fmt.Errorf("read entry info: %w", err)
		}
		items = append(items, Entry{
			Name:  entry.Name(),
			IsDir: entry.IsDir(),
			Size:  info.Size(),
			MTime: info.ModTime().UTC(),
		})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].IsDir != items[j].IsDir {
			return items[i].IsDir
		}
		return items[i].Name < items[j].Name
	})
	return relative, items, nil
}

// ReadFile 打开授权目录内的文件供只读下载。
func (s *Service) ReadFile(invitation *Invitation, relative string) (string, *os.File, fs.FileInfo, error) {
	relative, absolute, authorized, err := s.Resolve(invitation, relative)
	if err != nil {
		return "", nil, nil, err
	}
	if authorized == nil || relative == "" {
		return "", nil, nil, ErrDirectoryNotAllowed
	}
	info, err := os.Stat(absolute)
	if err != nil {
		if os.IsNotExist(err) {
			if syncErr := s.markMissingIfNeeded(invitation, authorized.Path); syncErr != nil {
				return "", nil, nil, syncErr
			}
			return "", nil, nil, ErrDirectoryMissing
		}
		return "", nil, nil, fmt.Errorf("stat file: %w", err)
	}
	if info.IsDir() {
		return "", nil, nil, fmt.Errorf("%w: path is a directory", ErrInvalidInput)
	}
	file, err := os.Open(absolute)
	if err != nil {
		return "", nil, nil, fmt.Errorf("open file: %w", err)
	}
	return filepath.Base(absolute), file, info, nil
}

// SyncOnce 扫描文件根，让授权目录与磁盘的移动/删除保持同步。
// 目录仍在原位置则刷新状态；消失则标记不可见；同名目录在新位置
// 出现时视为被移动，授权路径自动更新到新位置。
func (s *Service) SyncOnce() (int, error) {
	existing := map[string]bool{}
	err := filepath.WalkDir(s.root, func(current string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !entry.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(s.root, current)
		if err != nil {
			return err
		}
		existing[filepath.ToSlash(rel)] = true
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("scan file root: %w", err)
	}

	changed := 0
	nowText := s.now().UTC().Format(timeLayout)
	for _, invitation := range s.store.ActiveInvitations() {
		dirty := false
		for index := range invitation.Directories {
			dir := &invitation.Directories[index]
			if existing[dir.Path] {
				if !dir.Exists || dir.MissingAt != "" {
					dir.Exists = true
					dir.LastSeenAt = nowText
					dir.MissingAt = ""
					dirty = true
				}
				continue
			}
			base := path.Base(dir.Path)
			movedTo := ""
			for candidate := range existing {
				if path.Base(candidate) == base {
					movedTo = candidate
					break
				}
			}
			if movedTo != "" {
				dir.Path = movedTo
				dir.Exists = true
				dir.LastSeenAt = nowText
				dir.MissingAt = ""
			} else {
				dir.Exists = false
				dir.MissingAt = nowText
			}
			dirty = true
		}
		if dirty {
			if err := s.store.UpdateInvitation(invitation); err != nil {
				return changed, err
			}
			changed++
		}
	}
	return changed, nil
}

// StartSyncLoop 按固定间隔执行同步，直到 Stop 被调用。
func (s *Service) StartSyncLoop(interval time.Duration) {
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for range ticker.C {
			if _, err := s.SyncOnce(); err != nil {
				fmt.Fprintf(os.Stderr, "guest sync failed: %v\n", err)
			}
		}
	}()
}

func (s *Service) markMissingIfNeeded(invitation *Invitation, dirPath string) error {
	for index := range invitation.Directories {
		dir := &invitation.Directories[index]
		if dir.Path != dirPath || !dir.Exists {
			continue
		}
		dir.Exists = false
		dir.MissingAt = s.now().UTC().Format(timeLayout)
		return s.store.UpdateInvitation(invitation)
	}
	return nil
}

func (s *Service) insideRoot(absolute string) bool {
	rel, err := filepath.Rel(s.root, absolute)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
