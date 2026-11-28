package mfareset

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
	ErrInvalidInput     = errors.New("mfareset: invalid input")
	ErrInvalidState     = errors.New("mfareset: invalid state transition")
	ErrWindowNotAllowed = errors.New("mfareset: end condition not allowed by request")
	ErrHighSensitivity  = errors.New("mfareset: high-sensitivity app denied during recovery window")
)

// Notifier 外发通知接口，生产实现可对接邮件/短信网关。
type Notifier interface {
	Notify(n Notification) error
}

// Service 承载 MFA 重置工作流的业务规则。
type Service struct {
	store     *Store
	notifier  Notifier
	secret    []byte // 恢复令牌 HMAC 密钥
	now       func() time.Time
	maxWindow time.Duration
}

func NewService(store *Store, notifier Notifier, secret []byte, maxWindow time.Duration) *Service {
	return &Service{
		store:     store,
		notifier:  notifier,
		secret:    secret,
		now:       time.Now,
		maxWindow: maxWindow,
	}
}

// SetClock 注入时钟，便于测试窗口到期。
func (s *Service) SetClock(now func() time.Time) { s.now = now }

func newID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// signToken 用 HMAC-SHA256 为恢复窗口签发令牌。
func (s *Service) signToken(reqID, userID string, end time.Time) string {
	mac := hmac.New(sha256.New, s.secret)
	fmt.Fprintf(mac, "%s|%s|%d", reqID, userID, end.Unix())
	return hex.EncodeToString(mac.Sum(nil))
}

// Submit 员工提交重置申请：说明丢失原因、通知方式与结束条件。
func (s *Service) Submit(userID, reason string, channel NotifyChannel, ends []EndCondition) (*Request, error) {
	if userID == "" || reason == "" {
		return nil, fmt.Errorf("%w: user_id and reason are required", ErrInvalidInput)
	}
	switch channel {
	case NotifyEmail, NotifySMS, NotifyWebhook:
	default:
		return nil, fmt.Errorf("%w: unknown notify channel %q", ErrInvalidInput, channel)
	}
	if len(ends) == 0 {
		return nil, fmt.Errorf("%w: at least one end condition required", ErrInvalidInput)
	}
	for _, e := range ends {
		switch e {
		case EndOnWindowExpiry, EndOnReregister, EndOnAdminRevoke:
		default:
			return nil, fmt.Errorf("%w: unknown end condition %q", ErrInvalidInput, e)
		}
	}
	id, err := newID()
	if err != nil {
		return nil, err
	}
	r := &Request{
		ID:            id,
		UserID:        userID,
		Reason:        reason,
		NotifyChannel: channel,
		EndConditions: ends,
		Status:        StatusPending,
		CreatedAt:     s.now(),
	}
	s.store.Put(r)
	s.notify(r, "MFA 重置申请已提交", "您的 MFA 重置申请已进入审批流程。")
	return r, nil
}

func (s *Service) notify(r *Request, subject, body string) {
	if s.notifier == nil {
		return
	}
	_ = s.notifier.Notify(Notification{
		To:      r.UserID,
		Channel: r.NotifyChannel,
		Subject: subject,
		Body:    body,
		SentAt:  s.now(),
	})
}

func (r *Request) allows(c EndCondition) bool {
	for _, e := range r.EndConditions {
		if e == c {
			return true
		}
	}
	return false
}

// Approve 审批通过并签发临时恢复窗口，同时清空用户 MFA（由调用方集成）。
func (s *Service) Approve(id, approverID string, window time.Duration) (*Request, error) {
	r, err := s.store.Get(id)
	if err != nil {
		return nil, err
	}
	if r.Status != StatusPending {
		return nil, fmt.Errorf("%w: cannot approve %s", ErrInvalidState, r.Status)
	}
	if approverID == "" {
		return nil, fmt.Errorf("%w: approver_id is required", ErrInvalidInput)
	}
	if window <= 0 || window > s.maxWindow {
		return nil, fmt.Errorf("%w: window must be in (0, %s]", ErrInvalidInput, s.maxWindow)
	}
	now := s.now()
	end := now.Add(window)
	r.Window = &Window{Start: now, End: end, Token: s.signToken(r.ID, r.UserID, end)}
	r.Status = StatusApproved
	r.ApproverID = approverID
	r.DecidedAt = &now
	s.notify(r, "MFA 重置已批准",
		fmt.Sprintf("恢复窗口 %s 至 %s，期间无法访问高敏感应用，结束后须重新注册 MFA。",
			now.Format(time.RFC3339), end.Format(time.RFC3339)))
	return r, nil
}

// Reject 审批驳回。
func (s *Service) Reject(id, approverID, reason string) (*Request, error) {
	r, err := s.store.Get(id)
	if err != nil {
		return nil, err
	}
	if r.Status != StatusPending {
		return nil, fmt.Errorf("%w: cannot reject %s", ErrInvalidState, r.Status)
	}
	now := s.now()
	r.Status = StatusRejected
	r.ApproverID = approverID
	r.RejectReason = reason
	r.DecidedAt = &now
	s.notify(r, "MFA 重置被驳回", reason)
	return r, nil
}

// Revoke 管理员在窗口期内提前终止（需申请时声明 admin_revoke 结束条件）。
func (s *Service) Revoke(id, approverID string) (*Request, error) {
	r, err := s.store.Get(id)
	if err != nil {
		return nil, err
	}
	if r.Status != StatusApproved {
		return nil, fmt.Errorf("%w: cannot revoke %s", ErrInvalidState, r.Status)
	}
	if !r.allows(EndOnAdminRevoke) {
		return nil, ErrWindowNotAllowed
	}
	now := s.now()
	r.Status = StatusRevoked
	r.Window = nil
	r.CompletedAt = &now
	s.notify(r, "MFA 恢复窗口已撤销", "管理员已提前终止恢复窗口，请重新注册 MFA。")
	return r, nil
}

// Refresh 推进到期窗口：窗口结束即转入 expired，等待用户重新注册。
func (s *Service) Refresh(r *Request) {
	if r.Status == StatusApproved && r.Window != nil && !s.now().Before(r.Window.End) {
		if !r.allows(EndOnWindowExpiry) {
			return
		}
		r.Status = StatusExpired
		s.notify(r, "MFA 恢复窗口已结束", "恢复窗口已到期，请立即重新注册 MFA。")
	}
}

// Reregister 用户在窗口结束后重新注册 MFA，流程闭环。
// 窗口生效中不允许提前注册，除非申请声明了 reregister 结束条件。
func (s *Service) Reregister(id string) (*Request, error) {
	r, err := s.store.Get(id)
	if err != nil {
		return nil, err
	}
	s.Refresh(r)
	switch r.Status {
	case StatusExpired:
		// 正常路径：窗口已结束
	case StatusApproved:
		if !r.allows(EndOnReregister) {
			return nil, fmt.Errorf("%w: window still active", ErrInvalidState)
		}
	default:
		return nil, fmt.Errorf("%w: cannot reregister in %s", ErrInvalidState, r.Status)
	}
	now := s.now()
	r.Status = StatusCompleted
	if r.Window != nil {
		r.Window.Reregister = true
	}
	r.CompletedAt = &now
	s.notify(r, "MFA 已重新注册", "新的认证器已生效，重置流程结束。")
	return r, nil
}

// CheckAccess 判定用户能否访问指定敏感级别的应用。
// 恢复窗口生效期间禁止访问高敏感应用。
func (s *Service) CheckAccess(userID string, level Sensitivity) error {
	if level != SensitivityHigh {
		return nil
	}
	for _, r := range s.store.ActiveByUser(userID) {
		s.Refresh(r)
		if r.Status == StatusApproved && r.Window.Active(s.now()) {
			return fmt.Errorf("%w: request %s window until %s",
				ErrHighSensitivity, r.ID, r.Window.End.Format(time.RFC3339))
		}
	}
	return nil
}

// Get 返回单个申请（先推进到期状态）。
func (s *Service) Get(id string) (*Request, error) {
	r, err := s.store.Get(id)
	if err != nil {
		return nil, err
	}
	s.Refresh(r)
	return r, nil
}

// List 返回全部申请（先推进到期状态）。
func (s *Service) List() []*Request {
	rs := s.store.List()
	for _, r := range rs {
		s.Refresh(r)
	}
	return rs
}
