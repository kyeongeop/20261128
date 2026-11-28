package fileshare

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

var (
	ErrDirectoryFrozen = errors.New("shared directory is frozen")
	ErrNotFound        = errors.New("path not found")
	ErrInvalidPath     = errors.New("invalid path")
)

// 访问者类型：普通用户、访客和后台任务都受冻结策略约束。
const (
	ActorUser       = "user"
	ActorGuest      = "guest"
	ActorBackground = "background"
)

// Actor 标识一次访问的发起方。
type Actor struct {
	ID   string
	Type string
}

// Entry 是目录列表中的一项。
type Entry struct {
	Name  string `json:"name"`
	Path  string `json:"path"`
	IsDir bool   `json:"isDir"`
	Size  int64  `json:"size,omitempty"`
}

// OpenedFile 是一次通过访问守卫的只读文件句柄。
type OpenedFile struct {
	File io.ReadCloser
	Name string
	Size int64
}

// Store 是共享目录的唯一访问入口。任何读取（HTTP 请求或后台任务）
// 都必须经过 List/Open，冻结时访问会被拒绝并写入审计日志。
type Store struct {
	root   string
	freeze *FreezeManager
	audit  *AuditLog
}

func NewStore(root string, freeze *FreezeManager, audit *AuditLog) (*Store, error) {
	if err := os.MkdirAll(root, 0o755); err != nil {
		return nil, err
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	return &Store{root: abs, freeze: freeze, audit: audit}, nil
}

// resolve 将请求中的相对路径安全地映射到共享目录内，阻止路径穿越。
func (s *Store) resolve(rel string) (string, error) {
	trimmed := strings.TrimSpace(rel)
	for _, segment := range strings.FieldsFunc(trimmed, func(r rune) bool {
		return r == '/' || r == filepath.Separator
	}) {
		if segment == ".." {
			return "", ErrInvalidPath
		}
	}
	clean := filepath.Clean("/" + strings.TrimSpace(rel))
	target := filepath.Join(s.root, clean)
	relToRoot, err := filepath.Rel(s.root, target)
	if err != nil || relToRoot == ".." || strings.HasPrefix(relToRoot, ".."+string(os.PathSeparator)) {
		return "", ErrInvalidPath
	}
	return target, nil
}

// checkRead 是统一读取守卫：冻结时拒绝所有访问者并记录审计事件。
func (s *Store) checkRead(actor Actor, rel string) error {
	if s.freeze.IsFrozen() {
		s.audit.Record(Event{
			Action:  "access_denied",
			ActorID: actor.ID,
			Actor:   actor.Type,
			Path:    normalizeRel(rel),
			Reason:  "directory frozen",
			Granted: false,
		})
		return ErrDirectoryFrozen
	}
	return nil
}

func normalizeRel(rel string) string {
	clean := filepath.Clean("/" + strings.TrimSpace(rel))
	return strings.TrimPrefix(clean, "/")
}

// List 列出目录内容。冻结时拒绝并记录。
func (s *Store) List(actor Actor, rel string) ([]Entry, error) {
	if err := s.checkRead(actor, rel); err != nil {
		return nil, err
	}
	target, err := s.resolve(rel)
	if err != nil {
		return nil, err
	}
	dir, err := os.Open(target)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	info, err := dir.Stat()
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, ErrInvalidPath
	}
	names, err := dir.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	entries := make([]Entry, 0, len(names))
	for _, name := range names {
		full := filepath.Join(target, name)
		stat, err := os.Stat(full)
		if err != nil {
			continue
		}
		entryRel := normalizeRel(filepath.Join(rel, name))
		entries = append(entries, Entry{
			Name:  name,
			Path:  entryRel,
			IsDir: stat.IsDir(),
			Size:  stat.Size(),
		})
	}
	return entries, nil
}

// Open 打开文件用于只读下载。冻结时拒绝并记录。
func (s *Store) Open(actor Actor, rel string) (*OpenedFile, error) {
	if err := s.checkRead(actor, rel); err != nil {
		return nil, err
	}
	target, err := s.resolve(rel)
	if err != nil {
		return nil, err
	}
	file, err := os.Open(target)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	stat, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, err
	}
	if stat.IsDir() {
		file.Close()
		return nil, ErrInvalidPath
	}
	return &OpenedFile{File: file, Name: filepath.Base(target), Size: stat.Size()}, nil
}
