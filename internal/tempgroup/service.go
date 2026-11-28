package tempgroup

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

var (
	ErrInvalidInput    = errors.New("tempgroup: invalid input")
	ErrInvalidState    = errors.New("tempgroup: invalid state transition")
	ErrDuplicateMember = errors.New("tempgroup: user already has an effective membership in group")
)

// 历史资格区间的归档原因。
const (
	intervalRenewed = "renewed"
	intervalExpired = "expired"
	intervalRevoked = "revoked"
)

// Notifier 外发通知接口，生产实现可对接邮件/短信/Webhook 网关。
type Notifier interface {
	Notify(n Notification) error
}

// Service 承载临时组成员资格的业务规则。
type Service struct {
	store      *Store
	notifier   Notifier
	secret     []byte // 续期凭证 HMAC 密钥
	now        func() time.Time
	maxRenewal time.Duration // 单次续期可批准的最长延长
	remindIn   time.Duration // 到期前多久发送提醒
}

func NewService(store *Store, notifier Notifier, secret []byte, maxRenewal, remindIn time.Duration) *Service {
	return &Service{
		store:      store,
		notifier:   notifier,
		secret:     secret,
		now:        time.Now,
		maxRenewal: maxRenewal,
		remindIn:   remindIn,
	}
}

// SetClock 注入时钟，便于测试到期与提醒。
func (s *Service) SetClock(now func() time.Time) { s.now = now }

func newID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// signRenewal 用 HMAC-SHA256 为续期审批签发凭证，绑定资格与新到期时间。
func (s *Service) signRenewal(membershipID, userID string, newExpiry time.Time) string {
	mac := hmac.New(sha256.New, s.secret)
	fmt.Fprintf(mac, "%s|%s|%d", membershipID, userID, newExpiry.Unix())
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyRenewalToken 校验续期凭证是否与给定参数匹配（防篡改）。
func (s *Service) VerifyRenewalToken(membershipID, userID string, newExpiry time.Time, token string) bool {
	expected := s.signRenewal(membershipID, userID, newExpiry)
	return hmac.Equal([]byte(expected), []byte(token))
}

func (s *Service) notify(n Notification) {
	if s.notifier == nil {
		return
	}
	n.SentAt = s.now()
	_ = s.notifier.Notify(n)
}

// CreateGroup 创建受管理的用户组。
func (s *Service) CreateGroup(name, description string) (*Group, error) {
	if name == "" {
		return nil, fmt.Errorf("%w: group name is required", ErrInvalidInput)
	}
	id, err := newID()
	if err != nil {
		return nil, err
	}
	g := &Group{ID: id, Name: name, Description: description, CreatedAt: s.now()}
	s.store.PutGroup(g)
	return g, nil
}

// RegisterApp 注册依赖一个或多个组的下游应用。
func (s *Service) RegisterApp(name, webhook string, dependsOn []string) (*Application, error) {
	if name == "" || len(dependsOn) == 0 {
		return nil, fmt.Errorf("%w: app name and at least one dependent group are required", ErrInvalidInput)
	}
	for _, gid := range dependsOn {
		if _, err := s.store.GetGroup(gid); err != nil {
			return nil, fmt.Errorf("%w: dependent group %q: %v", ErrInvalidInput, gid, err)
		}
	}
	id, err := newID()
	if err != nil {
		return nil, err
	}
	a := &Application{
		ID: id, Name: name, WebhookURL: webhook, DependsOn: dependsOn,
		RegisteredAt: s.now(),
	}
	s.store.PutApp(a)
	return a, nil
}

// AddMembership 为用户加入临时成员资格，必须显式给出开始与到期时间。
func (s *Service) AddMembership(groupID, userID, createdBy, reason string,
	channel NotifyChannel, start, expire time.Time) (*Membership, error) {
	if _, err := s.store.GetGroup(groupID); err != nil {
		return nil, err
	}
	if userID == "" || createdBy == "" {
		return nil, fmt.Errorf("%w: user_id and created_by are required", ErrInvalidInput)
	}
	if !expire.After(start) {
		return nil, fmt.Errorf("%w: expire_at must be after start_at", ErrInvalidInput)
	}
	if start.Before(s.now().Add(-time.Minute)) {
		return nil, fmt.Errorf("%w: start_at cannot be in the past", ErrInvalidInput)
	}
	switch channel {
	case NotifyEmail, NotifySMS, NotifyWebhook:
	default:
		return nil, fmt.Errorf("%w: unknown notify channel %q", ErrInvalidInput, channel)
	}
	if existing := s.store.MembershipFor(groupID, userID); existing != nil {
		return nil, fmt.Errorf("%w: membership %s", ErrDuplicateMember, existing.ID)
	}
	id, err := newID()
	if err != nil {
		return nil, err
	}
	now := s.now()
	m := &Membership{
		ID: id, GroupID: groupID, UserID: userID,
		StartAt: start, ExpireAt: expire,
		Status:    StatusScheduled,
		Reason:    reason,
		CreatedBy: createdBy, CreatedAt: now, Channel: channel,
	}
	if !now.Before(start) {
		m.Status = StatusActive
	}
	s.store.PutMembership(m)
	return m, nil
}

// Refresh 推进单条资格：到期即自动移除并通知全部依赖应用。
func (s *Service) Refresh(m *Membership) {
	if m == nil || (m.Status != StatusActive && m.Status != StatusScheduled) {
		return
	}
	now := s.now()
	// 计划中的资格先转生效。
	if m.Status == StatusScheduled && !now.Before(m.StartAt) {
		m.Status = StatusActive
	}
	if now.Before(m.ExpireAt) {
		return
	}
	m.Status = StatusExpired
	at := now
	m.ExpiredAt = &at
	m.ReminderSentFor = nil
	s.archive(m, m.StartAt, m.ExpireAt, intervalExpired)
	s.store.PutMembership(m)
	s.notifyMember(m, "临时组成员资格已到期",
		fmt.Sprintf("您在组 %s 的临时资格已于 %s 到期并被自动移除。",
			m.GroupID, m.ExpireAt.Format(time.RFC3339)))
	s.broadcast(m, EventMembershipExpired)
}

// Revoke 管理员在到期前手动移除成员，同样通知依赖应用。
func (s *Service) Revoke(membershipID, approverID string) (*Membership, error) {
	m, err := s.store.GetMembership(membershipID)
	if err != nil {
		return nil, err
	}
	if approverID == "" {
		return nil, fmt.Errorf("%w: approver_id is required", ErrInvalidInput)
	}
	s.Refresh(m)
	if m.Status != StatusActive && m.Status != StatusScheduled {
		return nil, fmt.Errorf("%w: cannot revoke %s membership", ErrInvalidState, m.Status)
	}
	now := s.now()
	effectiveStart := m.StartAt
	if now.Before(effectiveStart) {
		effectiveStart = now
	}
	m.Status = StatusRevoked
	m.RevokedAt = &now
	m.ReminderSentFor = nil
	// 尚未生效的计划资格没有实际授权区间，不归档。
	if !now.Before(m.StartAt) {
		s.archive(m, effectiveStart, now, intervalRevoked)
	}
	s.store.PutMembership(m)
	s.notifyMember(m, "临时组成员资格已撤销",
		fmt.Sprintf("管理员 %s 已移除您在组 %s 的临时资格。", approverID, m.GroupID))
	s.broadcast(m, EventMembershipRevoked)
	return m, nil
}

// archive 追加一段不可变的历史资格区间。
func (s *Service) archive(m *Membership, start, end time.Time, reason string) {
	m.History = append(m.History, EligibilityInterval{Start: start, End: end, Reason: reason})
}

func (s *Service) notifyMember(m *Membership, subject, body string) {
	s.notify(Notification{
		To: m.UserID, Channel: m.Channel, Subject: subject, Body: body,
		GroupID: m.GroupID, UserID: m.UserID,
	})
}

// broadcast 把成员资格变更事件通知组的全部依赖应用，并落地审计事件。
func (s *Service) broadcast(m *Membership, event EventType) {
	for _, app := range s.store.AppsDependentOn(m.GroupID) {
		n := Notification{
			To: app.WebhookURL, Channel: NotifyWebhook,
			Application: app, Event: event,
			GroupID: m.GroupID, UserID: m.UserID,
			Subject: string(event),
			Body:    fmt.Sprintf("user=%s group=%s membership=%s", m.UserID, m.GroupID, m.ID),
		}
		s.notify(n)
		s.store.AppendEvent(n)
	}
}

// IsMember 判定用户在给定时刻是否为组的有效成员（会先推进到期状态）。
func (s *Service) IsMember(groupID, userID string) bool {
	m := s.store.MembershipFor(groupID, userID)
	if m == nil {
		return false
	}
	s.Refresh(m)
	return m.Effective(s.now())
}

// GetMembership 返回单条资格（先推进到期状态）。
func (s *Service) GetMembership(id string) (*Membership, error) {
	m, err := s.store.GetMembership(id)
	if err != nil {
		return nil, err
	}
	s.Refresh(m)
	return m, nil
}

// ListMemberships 返回组内全部资格（先推进到期状态）。
func (s *Service) ListMemberships(groupID string) ([]*Membership, error) {
	if _, err := s.store.GetGroup(groupID); err != nil {
		return nil, err
	}
	out := s.store.MembershipsInGroup(groupID)
	for _, m := range out {
		s.Refresh(m)
	}
	return out, nil
}

// EffectiveMemberships 返回用户当前在所有组内的有效资格。
func (s *Service) EffectiveMemberships(userID string) []*Membership {
	out := make([]*Membership, 0)
	for _, m := range s.store.Memberships() {
		if m.UserID != userID {
			continue
		}
		s.Refresh(m)
		if m.Effective(s.now()) {
			out = append(out, m)
		}
	}
	return out
}
