// Package audit implements an append-only, file-backed audit log with
// composable retrieval, release expansion and order-preserving export.
package audit

import (
	"strings"
	"time"
)

// Action enumerates the audited lifecycle events.
const (
	ActionUpload       = "upload"
	ActionSign         = "sign"
	ActionQuarantine   = "quarantine"
	ActionUnquarantine = "unquarantine"
	ActionPublish      = "publish"
	ActionDownload     = "download"
)

// Event is one immutable audit record. Detail may carry nested maps,
// for example request headers and payload fragments.
type Event struct {
	Seq       int64          `json:"seq"`
	Time      string         `json:"time"`
	Action    string         `json:"action"`
	Package   string         `json:"package"`
	Version   string         `json:"version"`
	User      string         `json:"user"`
	Client    string         `json:"client"`
	RequestID string         `json:"requestId"`
	ReleaseID string         `json:"releaseId,omitempty"`
	Detail    map[string]any `json:"detail,omitempty"`
}

// RedactedMarker replaces any secret-class value in exported output.
const RedactedMarker = "***REDACTED***"

// secretFragments are matched case-insensitively against every field name,
// including HTTP header names such as Authorization and X-Api-Key.
var secretFragments = []string{
	"password", "passwd", "secret", "token",
	"authorization", "apikey", "api-key",
}

// Redact returns a deep copy of the event with every secret-class field
// replaced. The original event, including the on-disk record, stays intact.
func Redact(event Event) Event {
	clone := event
	if event.Detail != nil {
		clone.Detail = redactValue(event.Detail, "").(map[string]any)
	}
	return clone
}

func isSecretName(name string) bool {
	lower := strings.ToLower(name)
	for _, fragment := range secretFragments {
		if strings.Contains(lower, fragment) {
			return true
		}
	}
	return false
}

func redactValue(value any, key string) any {
	if key != "" && isSecretName(key) {
		return RedactedMarker
	}
	switch typed := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(typed))
		for k, v := range typed {
			out[k] = redactValue(v, k)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for i, v := range typed {
			out[i] = redactValue(v, key)
		}
		return out
	default:
		return value
	}
}

// TimeOf parses the RFC3339Nano timestamp of an event.
func (e Event) TimeOf() (time.Time, error) {
	return time.Parse(time.RFC3339Nano, e.Time)
}
