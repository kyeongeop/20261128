package guest

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const timeLayout = time.RFC3339

// CreateInvitationRequest 是成员创建访客邀请时提交的字段。
type CreateInvitationRequest struct {
	DisplayName string   `json:"display_name"`
	Passphrase  string   `json:"passphrase,omitempty"`
	Directories []string `json:"directories"`
	ExpiresAt   string   `json:"expires_at"`
}

// Service 承载访客邀请、回收与文件访问的全部业务规则。
type Service struct {
	store *Store
	root  string
	now   func() time.Time
}

// NewService 组装业务服务。root 是团队文件的根目录。
func NewService(store *Store, root string) *Service {
	return &Service{store: store, root: filepath.Clean(root), now: time.Now}
}

// WithClock 替换时间来源，主要用于过期与同步相关测试。
func (s *Service) WithClock(clock func() time.Time) *Service {
	s.now = clock
	return s
}

// Root 返回文件根目录。
func (s *Service) Root() string {
	return s.root
}

// CreateInvitation 校验请求并落盘一条新邀请。
func (s *Service) CreateInvitation(req CreateInvitationRequest, invitedBy string) (*Invitation, error) {
	name := strings.TrimSpace(req.DisplayName)
	if name == "" {
		return nil, fmt.Errorf("%w: display_name is required", ErrInvalidInput)
	}
	expiresAt, err := time.Parse(timeLayout, strings.TrimSpace(req.ExpiresAt))
	if err != nil {
		return nil, fmt.Errorf("%w: expires_at must be RFC3339", ErrInvalidInput)
	}
	if !expiresAt.After(s.now()) {
		return nil, fmt.Errorf("%w: expires_at must be in the future", ErrInvalidInput)
	}
	if len(req.Directories) == 0 {
		return nil, fmt.Errorf("%w: at least one directory is required", ErrInvalidInput)
	}

	nowText := s.now().UTC().Format(timeLayout)
	seen := map[string]bool{}
	dirs := make([]Dir, 0, len(req.Directories))
	for _, raw := range req.Directories {
		clean, err := s.validateDirectory(raw)
		if err != nil {
			return nil, err
		}
		if seen[clean] {
			continue
		}
		seen[clean] = true
		dirs = append(dirs, Dir{Path: clean, Exists: true, LastSeenAt: nowText})
	}

	id, err := randomToken("inv-", 6)
	if err != nil {
		return nil, err
	}
	code, err := randomToken("invcode-", 12)
	if err != nil {
		return nil, err
	}
	invitation := &Invitation{
		ID:          id,
		Code:        code,
		DisplayName: name,
		Directories: dirs,
		ExpiresAt:   expiresAt.UTC().Format(timeLayout),
		InvitedBy:   invitedBy,
		CreatedAt:   nowText,
	}
	if strings.TrimSpace(req.Passphrase) != "" {
		invitation.PassphraseHash = hashPassphrase(req.Passphrase)
	}
	if err := s.store.AddInvitation(invitation); err != nil {
		return nil, err
	}
	return invitation, nil
}

// Revoke 允许邀请人随时回收邀请；回收后访客会话立即失效。
func (s *Service) Revoke(id string) (*Invitation, error) {
	invitation, err := s.store.GetInvitationByID(id)
	if err != nil {
		return nil, err
	}
	if invitation.Revoked {
		return invitation, nil
	}
	invitation.Revoked = true
	invitation.RevokedAt = s.now().UTC().Format(timeLayout)
	if err := s.store.UpdateInvitation(invitation); err != nil {
		return nil, err
	}
	return invitation, nil
}

// Join 处理访客首次加入：校验邀请码与口令后签发会话令牌。
func (s *Service) Join(code, passphrase string) (*Session, *Invitation, error) {
	invitation, err := s.store.GetInvitation(strings.TrimSpace(code))
	if err != nil {
		return nil, nil, err
	}
	if err := s.ensureUsable(invitation); err != nil {
		return nil, nil, err
	}
	if invitation.PassphraseHash != "" && hashPassphrase(passphrase) != invitation.PassphraseHash {
		return nil, nil, ErrBadPassphrase
	}
	token, err := randomToken("guest-", 32)
	if err != nil {
		return nil, nil, err
	}
	nowText := s.now().UTC().Format(timeLayout)
	session := &Session{
		Token:        token,
		InvitationID: invitation.ID,
		DisplayName:  invitation.DisplayName,
		CreatedAt:    nowText,
		LastSeenAt:   nowText,
	}
	if err := s.store.AddSession(session); err != nil {
		return nil, nil, err
	}
	return session, invitation, nil
}

// Authenticate 校验访客会话并确认邀请仍有效，每次请求都会调用。
func (s *Service) Authenticate(token string) (*Session, *Invitation, error) {
	session, err := s.store.GetSession(strings.TrimSpace(token))
	if err != nil {
		return nil, nil, err
	}
	invitation, err := s.store.GetInvitationByID(session.InvitationID)
	if err != nil {
		return nil, nil, err
	}
	if err := s.ensureUsable(invitation); err != nil {
		return nil, nil, err
	}
	_ = s.store.TouchSession(session.Token, s.now().UTC().Format(timeLayout))
	return session, invitation, nil
}

// Status 汇总邀请当前状态，供管理接口展示。
func (s *Service) Status(invitation *Invitation) string {
	if invitation.Revoked {
		return "revoked"
	}
	expiresAt, err := time.Parse(timeLayout, invitation.ExpiresAt)
	if err == nil && !s.now().Before(expiresAt) {
		return "expired"
	}
	for _, dir := range invitation.Directories {
		if !dir.Exists {
			return "missing"
		}
	}
	return "active"
}

// ListInvitations 透传持久层的邀请列表。
func (s *Service) ListInvitations() []*Invitation {
	return s.store.ListInvitations()
}

// ensureUsable 集中处理回收与过期两条硬性拦截规则。
func (s *Service) ensureUsable(invitation *Invitation) error {
	if invitation.Revoked {
		return ErrRevoked
	}
	expiresAt, err := time.Parse(timeLayout, invitation.ExpiresAt)
	if err == nil && !s.now().Before(expiresAt) {
		return ErrExpired
	}
	return nil
}

// validateDirectory 保证目录路径是根目录内真实存在的相对目录，
// 拒绝绝对路径、路径穿越和文件路径。
func (s *Service) validateDirectory(raw string) (string, error) {
	clean := filepath.ToSlash(filepath.Clean(strings.TrimSpace(raw)))
	if clean == "" || clean == "." || filepath.IsAbs(clean) || strings.HasPrefix(clean, "/") {
		return "", fmt.Errorf("%w: directory must be a relative path", ErrInvalidInput)
	}
	if clean == ".." || strings.HasPrefix(clean, "../") {
		return "", fmt.Errorf("%w: directory traversal is not allowed", ErrInvalidInput)
	}
	absolute := filepath.Join(s.root, filepath.FromSlash(clean))
	rel, err := filepath.Rel(s.root, absolute)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%w: directory escapes file root", ErrInvalidInput)
	}
	info, err := os.Stat(absolute)
	if err != nil {
		return "", fmt.Errorf("%w: directory %q not found", ErrInvalidInput, clean)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("%w: %q is not a directory", ErrInvalidInput, clean)
	}
	return clean, nil
}

func hashPassphrase(passphrase string) string {
	sum := sha256.Sum256([]byte(passphrase))
	return hex.EncodeToString(sum[:])
}

func randomToken(prefix string, size int) (string, error) {
	buf := make([]byte, size)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate random token: %w", err)
	}
	return prefix + hex.EncodeToString(buf), nil
}
