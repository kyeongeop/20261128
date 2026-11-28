// Package cleanup detects and removes permissions that no longer point at a
// usable resource or an active user.
package cleanup

import (
	"errors"
	"fmt"
	"time"
)

// Category is the single result assigned to each previewed permission.
type Category string

const (
	CategoryFileDeleted    Category = "file_deleted"
	CategoryDirectoryMoved Category = "directory_moved"
	CategoryUserDisabled   Category = "user_disabled"
	CategoryValid          Category = "valid"
)

// Action describes the change that execution should make for a preview item.
type Action string

const (
	ActionDeletePermission Action = "delete_permission"
	ActionMovePermission   Action = "move_permission"
	ActionNone             Action = "none"
)

// PermissionKind identifies the resource type stored by a permission.
type PermissionKind string

const (
	KindFile      PermissionKind = "file"
	KindDirectory PermissionKind = "directory"
)

// UserStatus controls whether a user may keep permissions.
type UserStatus string

const (
	UserActive   UserStatus = "active"
	UserDisabled UserStatus = "disabled"
)

// Permission is one row in the team's permission table.
//
// ResourceID is optional, but it is the most reliable way to recognize a
// directory after its path changes. When present it is matched against the
// optional resource catalog, the directory marker file, and the permission
// snapshot.
type Permission struct {
	ID         string         `json:"id"`
	UserID     string         `json:"user_id"`
	Path       string         `json:"path"`
	Kind       PermissionKind `json:"kind"`
	ResourceID string         `json:"resource_id,omitempty"`
}

// User is one account known to the sharing application.
type User struct {
	ID     string     `json:"id"`
	Name   string     `json:"name,omitempty"`
	Status UserStatus `json:"status"`
}

// Resource is an optional current-location catalog entry. It is especially
// useful when a moved directory does not contain an identity marker.
type Resource struct {
	ID   string         `json:"id"`
	Path string         `json:"path"`
	Kind PermissionKind `json:"kind"`
}

// PreviewItem is an immutable decision for one permission.
type PreviewItem struct {
	PermissionID string         `json:"permission_id"`
	UserID       string         `json:"user_id"`
	ResourceID   string         `json:"resource_id,omitempty"`
	Kind         PermissionKind `json:"kind"`
	OldPath      string         `json:"old_path"`
	NewPath      string         `json:"new_path,omitempty"`
	Category     Category       `json:"category"`
	Action       Action         `json:"action"`
	Reason       string         `json:"reason"`
}

// PreviewSummary contains one count for every supported category.
type PreviewSummary struct {
	FileDeleted    int `json:"file_deleted"`
	DirectoryMoved int `json:"directory_moved"`
	UserDisabled   int `json:"user_disabled"`
	Valid          int `json:"valid"`
}

// Preview is the report returned before anything is changed. Items is also
// persisted so execution operates on exactly what the operator reviewed.
type Preview struct {
	ID         string         `json:"id"`
	CreatedAt  time.Time      `json:"created_at"`
	Root       string         `json:"root"`
	Summary    PreviewSummary `json:"summary"`
	Items      []PreviewItem  `json:"items"`
	Total      int            `json:"total"`
	Executable int            `json:"executable"`
}

// ChangeStatus is the state of a single manifest entry.
type ChangeStatus string

const (
	ChangePending ChangeStatus = "pending"
	ChangeApplied ChangeStatus = "applied"
	ChangeFailed  ChangeStatus = "failed"
	ChangeSkipped ChangeStatus = "skipped"
)

// Change is one recorded item in an execution's change manifest.
type Change struct {
	PermissionID string         `json:"permission_id"`
	UserID       string         `json:"user_id"`
	Category     Category       `json:"category"`
	Action       Action         `json:"action"`
	Kind         PermissionKind `json:"kind"`
	OldPath      string         `json:"old_path"`
	NewPath      string         `json:"new_path,omitempty"`
	Status       ChangeStatus   `json:"status"`
	Attempts     int            `json:"attempts"`
	LastError    string         `json:"last_error,omitempty"`
	AppliedAt    *time.Time     `json:"applied_at,omitempty"`
}

// Manifest is the durable change list produced while executing a preview.
type Manifest struct {
	JobID     string    `json:"job_id"`
	PreviewID string    `json:"preview_id"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	Changes   []Change  `json:"changes"`
}

// RoundStatus records the outcome of one resumable execution round.
type RoundStatus string

const (
	RoundCompleted RoundStatus = "completed"
	RoundPartial   RoundStatus = "partial"
	RoundFailed    RoundStatus = "failed"
)

// Round records a bounded execution attempt. A failed round can be resumed
// from its saved cursor without replaying already applied changes.
type Round struct {
	Number      int         `json:"number"`
	Status      RoundStatus `json:"status"`
	StartedAt   time.Time   `json:"started_at"`
	FinishedAt  time.Time   `json:"finished_at"`
	CursorStart int         `json:"cursor_start"`
	CursorEnd   int         `json:"cursor_end"`
	Applied     int         `json:"applied"`
	Failed      int         `json:"failed"`
	Failure     string      `json:"failure,omitempty"`
}

// JobStatus is the durable state of an execution.
type JobStatus string

const (
	JobRunning   JobStatus = "running"
	JobPartial   JobStatus = "partial"
	JobFailed    JobStatus = "failed"
	JobCompleted JobStatus = "completed"
)

// Job is the durable, resumable execution state.
type Job struct {
	ID          string    `json:"id"`
	PreviewID   string    `json:"preview_id"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	Status      JobStatus `json:"status"`
	NextIndex   int       `json:"next_index"`
	TotalItems  int       `json:"total_items"`
	Rounds      []Round   `json:"rounds"`
	LastFailure string    `json:"last_failure,omitempty"`
}

// ExecutionResult is returned by start and resume operations.
type ExecutionResult struct {
	Job      Job      `json:"job"`
	Manifest Manifest `json:"manifest"`
}

// ExecuteOptions bounds a round. A zero BatchSize uses DefaultBatchSize.
type ExecuteOptions struct {
	BatchSize int `json:"batch_size,omitempty"`
}

// DefaultBatchSize is intentionally small enough to give operators frequent
// checkpoints while still amortizing file I/O.
const DefaultBatchSize = 100

var (
	ErrPreviewNotFound = errors.New("preview not found")
	ErrJobNotFound     = errors.New("job not found")
)

func (c Category) valid() bool {
	switch c {
	case CategoryFileDeleted, CategoryDirectoryMoved, CategoryUserDisabled, CategoryValid:
		return true
	default:
		return false
	}
}

func (k PermissionKind) valid() bool {
	return k == KindFile || k == KindDirectory
}

func (s UserStatus) active() bool {
	return s == UserActive
}

func (o *ExecuteOptions) normalized() (int, error) {
	if o == nil || o.BatchSize == 0 {
		return DefaultBatchSize, nil
	}
	if o.BatchSize < 0 {
		return 0, fmt.Errorf("batch_size must be positive")
	}
	return o.BatchSize, nil
}
