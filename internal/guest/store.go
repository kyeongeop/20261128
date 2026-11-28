package guest

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// Invitation 是一条访客邀请。目录使用相对于文件根的逻辑路径，
// 这样目录被移动后仍可通过同步流程追踪到新位置。
type Invitation struct {
	ID             string `json:"id"`
	Code           string `json:"code"`
	DisplayName    string `json:"display_name"`
	PassphraseHash string `json:"passphrase_hash,omitempty"`
	Directories    []Dir  `json:"directories"`
	ExpiresAt      string `json:"expires_at"`
	InvitedBy      string `json:"invited_by"`
	CreatedAt      string `json:"created_at"`
	Revoked        bool   `json:"revoked"`
	RevokedAt      string `json:"revoked_at,omitempty"`
}

// Dir 描述访客被授权的目录及其在磁盘上的当前状态。
type Dir struct {
	Path       string `json:"path"`
	Exists     bool   `json:"exists"`
	LastSeenAt string `json:"last_seen_at,omitempty"`
	MissingAt  string `json:"missing_at,omitempty"`
}

// Session 是访客首次加入后签发的会话。
type Session struct {
	Token        string `json:"token"`
	InvitationID string `json:"invitation_id"`
	DisplayName  string `json:"display_name"`
	CreatedAt    string `json:"created_at"`
	LastSeenAt   string `json:"last_seen_at"`
}

type snapshot struct {
	Invitations []*Invitation `json:"invitations"`
	Sessions    []*Session    `json:"sessions"`
}

// Store 以 JSON 文件持久化邀请和会话，所有读写都经过互斥保护。
type Store struct {
	mu   sync.RWMutex
	path string
	data snapshot
}

// OpenStore 打开（不存在则创建）持久化文件。
func OpenStore(path string) (*Store, error) {
	store := &Store{path: path, data: snapshot{Invitations: []*Invitation{}, Sessions: []*Session{}}}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return store, store.persistLocked()
		}
		return nil, fmt.Errorf("open store %q: %w", path, err)
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &store.data); err != nil {
			return nil, fmt.Errorf("parse store %q: %w", path, err)
		}
	}
	if store.data.Invitations == nil {
		store.data.Invitations = []*Invitation{}
	}
	if store.data.Sessions == nil {
		store.data.Sessions = []*Session{}
	}
	return store, nil
}

func (s *Store) persistLocked() error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return fmt.Errorf("create store dir: %w", err)
	}
	raw, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal store: %w", err)
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("write store temp: %w", err)
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return fmt.Errorf("replace store file: %w", err)
	}
	return nil
}

// AddInvitation 追加一条邀请并落盘。
func (s *Store) AddInvitation(inv *Invitation) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data.Invitations = append(s.data.Invitations, cloneInvitation(inv))
	return s.persistLocked()
}

// UpdateInvitation 按 ID 替换邀请；返回 ErrNotFound。
func (s *Store) UpdateInvitation(inv *Invitation) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for index, current := range s.data.Invitations {
		if current.ID == inv.ID {
			s.data.Invitations[index] = cloneInvitation(inv)
			return s.persistLocked()
		}
	}
	return ErrNotFound
}

// GetInvitation 按邀请码读取邀请副本。
func (s *Store) GetInvitation(code string) (*Invitation, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, inv := range s.data.Invitations {
		if inv.Code == code {
			return cloneInvitation(inv), nil
		}
	}
	return nil, ErrNotFound
}

// GetInvitationByID 按 ID 读取邀请副本。
func (s *Store) GetInvitationByID(id string) (*Invitation, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, inv := range s.data.Invitations {
		if inv.ID == id {
			return cloneInvitation(inv), nil
		}
	}
	return nil, ErrNotFound
}

// ListInvitations 返回全部邀请的副本，供成员管理使用。
func (s *Store) ListInvitations() []*Invitation {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*Invitation, 0, len(s.data.Invitations))
	for _, inv := range s.data.Invitations {
		out = append(out, cloneInvitation(inv))
	}
	return out
}

// AddSession 存访客会话并落盘。
func (s *Store) AddSession(session *Session) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data.Sessions = append(s.data.Sessions, cloneSession(session))
	return s.persistLocked()
}

// GetSession 按令牌读取会话副本。
func (s *Store) GetSession(token string) (*Session, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, session := range s.data.Sessions {
		if session.Token == token {
			return cloneSession(session), nil
		}
	}
	return nil, ErrNotFound
}

// TouchSession 更新会话最近访问时间。
func (s *Store) TouchSession(token, now string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, session := range s.data.Sessions {
		if session.Token == token {
			session.LastSeenAt = now
			return s.persistLocked()
		}
	}
	return ErrNotFound
}

// ActiveInvitations 返回未回收邀请的副本，供后台同步遍历。
func (s *Store) ActiveInvitations() []*Invitation {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*Invitation, 0)
	for _, inv := range s.data.Invitations {
		if !inv.Revoked {
			out = append(out, cloneInvitation(inv))
		}
	}
	return out
}

func cloneInvitation(inv *Invitation) *Invitation {
	copyInv := *inv
	copyInv.Directories = append([]Dir(nil), inv.Directories...)
	return &copyInv
}

func cloneSession(session *Session) *Session {
	copySession := *session
	return &copySession
}
