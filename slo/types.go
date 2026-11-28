package slo

import "time"

type AppConfig struct {
	ID        string        `json:"id"`
	Name      string        `json:"name"`
	LogoutURL string        `json:"logout_url"`
	Secret    []byte        `json:"-"`
	Timeout   time.Duration `json:"-"`
}

type LogoutEvent struct {
	ID        string    `json:"id"`
	UserID    string    `json:"user_id"`
	SessionID string    `json:"session_id"`
	IssuedAt  time.Time `json:"issued_at"`
}

type DeliveryState string

const (
	DeliveryPending DeliveryState = "pending"
	DeliveryAcked   DeliveryState = "acked"
)

const (
	ChannelPush = "push"
	ChannelPull = "pull"
)

type Attempt struct {
	At      time.Time `json:"at"`
	Channel string    `json:"channel"`
	Success bool      `json:"success"`
	Status  int       `json:"status,omitempty"`
	Error   string    `json:"error,omitempty"`
}

type Delivery struct {
	EventID  string        `json:"event_id"`
	AppID    string        `json:"app_id"`
	State    DeliveryState `json:"state"`
	Attempts []Attempt     `json:"attempts"`
	AckedAt  *time.Time    `json:"acked_at,omitempty"`
}

type EventStatus struct {
	Event      LogoutEvent `json:"event"`
	Deliveries []Delivery  `json:"deliveries"`
}

type PendingRef struct {
	Event    LogoutEvent
	App      AppConfig
	Delivery Delivery
}
