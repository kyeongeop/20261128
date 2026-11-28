package timeline

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

// Action is the kind of activity recorded on a file.
type Action string

const (
	ActionCreated    Action = "created"
	ActionAuthorized Action = "authorized"
	ActionPreviewed  Action = "previewed"
	ActionDownloaded Action = "downloaded"
	ActionRevoked    Action = "revoked"
	ActionMoved      Action = "moved"
)

// AllActions lists every action that can appear on a timeline, in the order
// the UI presents them.
var AllActions = []Action{
	ActionCreated,
	ActionAuthorized,
	ActionPreviewed,
	ActionDownloaded,
	ActionRevoked,
	ActionMoved,
}

// Event is one immutable entry on a file's access timeline.
type Event struct {
	Key        string    `json:"key"`
	FileID     string    `json:"file_id"`
	Sequence   int64     `json:"sequence"`
	Action     Action    `json:"action"`
	ActorID    string    `json:"actor_id"`
	OccurredAt time.Time `json:"occurred_at"`
	VersionID  string    `json:"version_id,omitempty"`
	TargetUser string    `json:"target_user,omitempty"`
	FromPath   string    `json:"from_path,omitempty"`
	ToPath     string    `json:"to_path,omitempty"`
	Detail     string    `json:"detail,omitempty"`
	ClientID   string    `json:"client_id,omitempty"`
}

// EventInput is a reported activity. ClientID lets the reporter supply an
// idempotency key; when it is empty a deterministic key is derived.
type EventInput struct {
	FileID     string    `json:"file_id"`
	Action     Action    `json:"action"`
	ActorID    string    `json:"actor_id"`
	OccurredAt time.Time `json:"occurred_at"`
	VersionID  string    `json:"version_id,omitempty"`
	TargetUser string    `json:"target_user,omitempty"`
	FromPath   string    `json:"from_path,omitempty"`
	ToPath     string    `json:"to_path,omitempty"`
	Detail     string    `json:"detail,omitempty"`
	ClientID   string    `json:"client_id,omitempty"`
}

var (
	ErrEmptyFileID = errors.New("file_id is required")
	ErrEmptyActor  = errors.New("actor_id is required")
	ErrBadTime     = errors.New("occurred_at must be a valid timestamp")
	ErrBadAction   = errors.New("unknown action")
)

// Validate checks the fields that every action needs and the per-action
// requirements.
func (in EventInput) Validate() error {
	if strings.TrimSpace(in.FileID) == "" {
		return ErrEmptyFileID
	}
	if strings.TrimSpace(in.ActorID) == "" {
		return ErrEmptyActor
	}
	if in.OccurredAt.IsZero() {
		return ErrBadTime
	}
	switch in.Action {
	case ActionAuthorized, ActionRevoked:
		if strings.TrimSpace(in.TargetUser) == "" {
			return errors.New("target_user is required for " + string(in.Action))
		}
	case ActionMoved:
		if strings.TrimSpace(in.ToPath) == "" {
			return errors.New("to_path is required for moved")
		}
	case ActionCreated, ActionPreviewed, ActionDownloaded:
	default:
		return ErrBadAction
	}
	return nil
}

// DedupKey returns the stable key used to collapse duplicate reports.
// A supplied client id wins so callers control idempotency; otherwise the key
// is a hash of the event's identity fields. Deleted keys stay in the tombstone
// set, so a repeated report cannot resurrect a removed event.
func DedupKey(in EventInput) string {
	if id := strings.TrimSpace(in.ClientID); id != "" {
		return "cid:" + id
	}
	segments := []string{
		in.FileID,
		string(in.Action),
		in.ActorID,
		in.OccurredAt.UTC().Format(time.RFC3339Nano),
		in.VersionID,
		in.TargetUser,
		in.FromPath,
		in.ToPath,
		in.Detail,
	}
	h := sha256.New()
	for _, seg := range segments {
		h.Write([]byte(seg))
		h.Write([]byte{0})
	}
	return "h:" + hex.EncodeToString(h.Sum(nil))
}
