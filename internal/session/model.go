package session

import "time"

// SessionStatus describes the lifecycle state of a session.
type SessionStatus string

const (
	StatusActive     SessionStatus = "active"
	StatusTerminated SessionStatus = "terminated"
)

// Session is a single sign-on session bound to a user, device and app.
type Session struct {
	ID               string        `json:"id"`
	UserID           string        `json:"user_id"`
	DeviceID         string        `json:"device_id"`
	AppID            string        `json:"app_id"`
	CreatedAt        time.Time     `json:"created_at"`
	ExpiresAt        time.Time     `json:"expires_at"`
	Status           SessionStatus `json:"status"`
	TerminatedAt     *time.Time    `json:"terminated_at,omitempty"`
	TerminationJobID string        `json:"termination_job_id,omitempty"`
	// RefreshTokenHash is the SHA-256 hash of the refresh token; the raw
	// token is only ever returned to the client once.
	RefreshTokenHash string `json:"refresh_token_hash"`
}

// TerminationFilter selects sessions for a bulk termination job. Empty
// fields act as wildcards; zero time bounds are ignored.
type TerminationFilter struct {
	UserIDs       []string   `json:"user_ids,omitempty"`
	DeviceIDs     []string   `json:"device_ids,omitempty"`
	AppIDs        []string   `json:"app_ids,omitempty"`
	CreatedAfter  *time.Time `json:"created_after,omitempty"`
	CreatedBefore *time.Time `json:"created_before,omitempty"`
}

// Matches reports whether the session falls inside the filter.
func (f TerminationFilter) Matches(s Session) bool {
	if len(f.UserIDs) > 0 && !contains(f.UserIDs, s.UserID) {
		return false
	}
	if len(f.DeviceIDs) > 0 && !contains(f.DeviceIDs, s.DeviceID) {
		return false
	}
	if len(f.AppIDs) > 0 && !contains(f.AppIDs, s.AppID) {
		return false
	}
	if f.CreatedAfter != nil && s.CreatedAt.Before(*f.CreatedAfter) {
		return false
	}
	if f.CreatedBefore != nil && s.CreatedAt.After(*f.CreatedBefore) {
		return false
	}
	return true
}

func contains(list []string, v string) bool {
	for _, item := range list {
		if item == v {
			return true
		}
	}
	return false
}

// TerminationJob records one bulk termination run.
type TerminationJob struct {
	ID             string            `json:"id"`
	Filter         TerminationFilter `json:"filter"`
	Reason         string            `json:"reason"`
	RequestedBy    string            `json:"requested_by"`
	CreatedAt      time.Time         `json:"created_at"`
	TerminatedIDs  []string          `json:"terminated_session_ids"`
	AffectedApps   []string          `json:"affected_apps"`
	NotifiedApps   []string          `json:"notified_apps"`
	UnnotifiedApps []string          `json:"unnotified_apps"`
}

// RetryItem is an app notification that failed and awaits redelivery.
type RetryItem struct {
	ID         string    `json:"id"`
	JobID      string    `json:"job_id"`
	AppID      string    `json:"app_id"`
	SessionIDs []string  `json:"session_ids"`
	Reason     string    `json:"reason"`
	Attempts   int       `json:"attempts"`
	LastError  string    `json:"last_error"`
	CreatedAt  time.Time `json:"created_at"`
	NextRetry  time.Time `json:"next_retry"`
}
