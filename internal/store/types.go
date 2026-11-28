package store

import "time"

// PackageStatus is the lifecycle state of a stored package version.
type PackageStatus string

const (
	StatusActive  PackageStatus = "active"
	StatusPending PackageStatus = "pending_delete"
	StatusDeleted PackageStatus = "deleted"
)

// Package is one uploaded package version.
type Package struct {
	Name     string        `json:"name"`
	Version  string        `json:"version"`
	SHA256   string        `json:"sha256"`
	Size     int64         `json:"size"`
	Uploader string        `json:"uploader"`
	Uploaded time.Time     `json:"uploaded_at"`
	Status   PackageStatus `json:"status"`
}

// DownloadRecord captures one package download.
type DownloadRecord struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	Version string    `json:"version"`
	Who     string    `json:"who"`
	At      time.Time `json:"at"`
}

// Build is one pipeline build run and the package versions it consumes.
type Build struct {
	ID    string       `json:"id"`
	Who   string       `json:"who"`
	At    time.Time    `json:"at"`
	State string       `json:"state"`
	Uses  []PackageRef `json:"uses"`
}

// PackageRef identifies one package version used by a build.
type PackageRef struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Key returns the canonical "name@version" identifier of the reference.
func (r PackageRef) Key() string { return r.Name + "@" + r.Version }

// DeleteStage is the state machine stage of a deletion request.
type DeleteStage string

const (
	StagePending   DeleteStage = "pending" // within cooling-off period, revocable
	StageExpired   DeleteStage = "expired" // period elapsed, awaiting confirm
	StageWithdrawn DeleteStage = "withdrawn"
	StageConfirmed DeleteStage = "confirmed"
)

// DeleteRequest is a cooling-off deletion request for one package version.
type DeleteRequest struct {
	ID        string      `json:"id"`
	Name      string      `json:"name"`
	Version   string      `json:"version"`
	Requester string      `json:"requester"`
	CreatedAt time.Time   `json:"created_at"`
	ExpiresAt time.Time   `json:"expires_at"`
	Stage     DeleteStage `json:"stage"`
	// Confirmation fields, populated once the cooling-off period is over.
	Confirmer   string     `json:"confirmer,omitempty"`
	ConfirmedAt *time.Time `json:"confirmed_at,omitempty"`
	WithdrawnAt *time.Time `json:"withdrawn_at,omitempty"`
}

// State is the full persisted state of the repository.
type State struct {
	Packages  map[string]*Package       `json:"packages"`
	Downloads []DownloadRecord          `json:"downloads"`
	Builds    []Build                   `json:"builds"`
	Deletes   map[string]*DeleteRequest `json:"delete_requests"`
	Seq       int64                     `json:"seq"`
}

func newState() *State {
	return &State{
		Packages: map[string]*Package{},
		Deletes:  map[string]*DeleteRequest{},
	}
}
