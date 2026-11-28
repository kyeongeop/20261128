package tempgroup

import "time"

// MembershipStatus 表示临时成员资格的生命周期状态。
type MembershipStatus string

const (
	StatusScheduled MembershipStatus = "scheduled" // 已加入，开始时间未到
	StatusActive    MembershipStatus = "active"    // 生效中
	StatusExpired   MembershipStatus = "expired"   // 已到期自动移除
	StatusRevoked   MembershipStatus = "revoked"   // 管理员提前移除
)

// RenewalStatus 表示续期申请的审批状态。
type RenewalStatus string

const (
	RenewalPending  RenewalStatus = "pending"
	RenewalApproved RenewalStatus = "approved"
	RenewalRejected RenewalStatus = "rejected"
)

// NotifyChannel 通知方式。
type NotifyChannel string

const (
	NotifyEmail   NotifyChannel = "email"
	NotifySMS     NotifyChannel = "sms"
	NotifyWebhook NotifyChannel = "webhook"
)

// Group 是受成员资格管理的用户组。
type Group struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

// EligibilityInterval 记录一段已经失效的历史资格区间。
// 历史资格一经归档即不可变，任何手动操作都不能覆盖它。
type EligibilityInterval struct {
	Start  time.Time `json:"start"`
	End    time.Time `json:"end"`
	Reason string    `json:"reason,omitempty"` // expired / revoked
}

// Membership 是组内的一条临时成员资格。
type Membership struct {
	ID        string           `json:"id"`
	GroupID   string           `json:"group_id"`
	UserID    string           `json:"user_id"`
	StartAt   time.Time        `json:"start_at"`
	ExpireAt  time.Time        `json:"expire_at"`
	Status    MembershipStatus `json:"status"`
	Reason    string           `json:"reason,omitempty"` // 加入事由
	CreatedBy string           `json:"created_by"`
	CreatedAt time.Time        `json:"created_at"`
	Channel   NotifyChannel    `json:"channel"` // 到期/提醒通知方式

	// 已失效的历史资格区间，按结束时间升序保存。
	History []EligibilityInterval `json:"history,omitempty"`

	// 到期提醒去重：记录已发送提醒对应的到期时间。
	ReminderSentFor *time.Time `json:"reminder_sent_for,omitempty"`

	ExpiredAt *time.Time `json:"expired_at,omitempty"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
}

// Effective 判断资格在给定时刻是否有效（已开始且未到期）。
func (m *Membership) Effective(now time.Time) bool {
	return m != nil && !now.Before(m.StartAt) && now.Before(m.ExpireAt) &&
		(m.Status == StatusActive || m.Status == StatusScheduled)
}

// RenewalRequest 是一次临时成员资格的续期申请。
type RenewalRequest struct {
	ID           string        `json:"id"`
	MembershipID string        `json:"membership_id"`
	GroupID      string        `json:"group_id"`
	UserID       string        `json:"user_id"`
	RequestedFor time.Time     `json:"requested_for"` // 申请人期望的新到期时间
	Reason       string        `json:"reason"`
	Status       RenewalStatus `json:"status"`
	ApproverID   string        `json:"approver_id,omitempty"`
	RejectReason string        `json:"reject_reason,omitempty"`
	Token        string        `json:"token,omitempty"` // 审批通过时 HMAC 签发的续期凭证
	CreatedAt    time.Time     `json:"created_at"`
	DecidedAt    *time.Time    `json:"decided_at,omitempty"`
}

// Application 是依赖组权限的下游应用，成员资格变化时需要通知。
type Application struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	WebhookURL   string    `json:"webhook_url,omitempty"`
	DependsOn    []string  `json:"depends_on"` // 依赖的组 ID
	RegisteredAt time.Time `json:"registered_at"`
}

// EventType 标记外发给依赖应用的成员资格变更事件。
type EventType string

const (
	EventMembershipExpired EventType = "membership.expired"
	EventMembershipRevoked EventType = "membership.revoked"
)

// Notification 记录一次外发通知（由 Notifier 落地）。
type Notification struct {
	To          string        `json:"to"`
	Channel     NotifyChannel `json:"channel"`
	Subject     string        `json:"subject"`
	Body        string        `json:"body"`
	SentAt      time.Time     `json:"sent_at"`
	Application *Application  `json:"application,omitempty"`
	Event       EventType     `json:"event,omitempty"`
	GroupID     string        `json:"group_id,omitempty"`
	UserID      string        `json:"user_id,omitempty"`
}
