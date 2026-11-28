package mfareset

import "time"

// Status 表示 MFA 重置申请的生命周期状态。
type Status string

const (
	StatusPending   Status = "pending"   // 已提交，等待审批
	StatusApproved  Status = "approved"  // 已批准，恢复窗口生效中
	StatusRejected  Status = "rejected"  // 已驳回
	StatusExpired   Status = "expired"   // 窗口已结束，等待用户重新注册 MFA
	StatusCompleted Status = "completed" // 用户已重新注册 MFA，流程闭环
	StatusRevoked   Status = "revoked"   // 管理员提前终止窗口
)

// NotifyChannel 通知方式。
type NotifyChannel string

const (
	NotifyEmail   NotifyChannel = "email"
	NotifySMS     NotifyChannel = "sms"
	NotifyWebhook NotifyChannel = "webhook"
)

// EndCondition 窗口结束条件。
type EndCondition string

const (
	EndOnWindowExpiry EndCondition = "window_expiry" // 窗口到期自动结束
	EndOnReregister   EndCondition = "reregister"    // 用户完成重新注册即结束
	EndOnAdminRevoke  EndCondition = "admin_revoke"  // 管理员可手动撤销
)

// Sensitivity 应用敏感级别。
type Sensitivity string

const (
	SensitivityNormal Sensitivity = "normal"
	SensitivityHigh   Sensitivity = "high"
)

// Request 是一次 MFA 重置申请。
type Request struct {
	ID            string         `json:"id"`
	UserID        string         `json:"user_id"`
	Reason        string         `json:"reason"`         // 丢失原因说明
	NotifyChannel NotifyChannel  `json:"notify_channel"` // 通知方式
	EndConditions []EndCondition `json:"end_conditions"` // 允许的结束条件
	Status        Status         `json:"status"`
	Window        *Window        `json:"window,omitempty"`
	ApproverID    string         `json:"approver_id,omitempty"`
	RejectReason  string         `json:"reject_reason,omitempty"`
	CreatedAt     time.Time      `json:"created_at"`
	DecidedAt     *time.Time     `json:"decided_at,omitempty"`
	CompletedAt   *time.Time     `json:"completed_at,omitempty"`
}

// Window 是审批通过后签发的临时恢复窗口。
type Window struct {
	Start      time.Time `json:"start"`
	End        time.Time `json:"end"`
	Token      string    `json:"token"` // HMAC 签发的恢复令牌
	Reregister bool      `json:"-"`     // 用户是否已完成重新注册
}

// Active 判断窗口当前是否生效。
func (w *Window) Active(now time.Time) bool {
	return w != nil && !now.Before(w.Start) && now.Before(w.End) && !w.Reregister
}

// Notification 记录一次外发通知（由 Notifier 落地）。
type Notification struct {
	To      string        `json:"to"`
	Channel NotifyChannel `json:"channel"`
	Subject string        `json:"subject"`
	Body    string        `json:"body"`
	SentAt  time.Time     `json:"sent_at"`
}
