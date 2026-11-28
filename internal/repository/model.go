package repository

import "time"

type PackageStatus string

const (
	StatusActive      PackageStatus = "active"
	StatusQuarantined PackageStatus = "quarantined"
)

type Action string

const (
	ActionPublish       Action = "publish"
	ActionQuarantine    Action = "quarantine"
	ActionUnquarantine  Action = "unquarantine"
	ActionAdminOverride Action = "admin_override"
)

type FileEvidence struct {
	Path   string `json:"path"`
	Type   string `json:"type"`
	Mode   int64  `json:"mode"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256,omitempty"`
}

type ArchiveEvidence struct {
	SHA256 string         `json:"sha256"`
	Size   int64          `json:"size"`
	Files  []FileEvidence `json:"files"`
}

type VersionInfo struct {
	Version     string          `json:"version"`
	PublishedAt time.Time       `json:"published_at"`
	PublishedBy string          `json:"published_by"`
	Archive     ArchiveEvidence `json:"archive"`
}

type QuarantineInfo struct {
	Reason        string    `json:"reason"`
	QuarantinedBy string    `json:"quarantined_by"`
	QuarantinedAt time.Time `json:"quarantined_at"`
}

type PackageInfo struct {
	Name       string          `json:"name"`
	Status     PackageStatus   `json:"status"`
	CreatedAt  time.Time       `json:"created_at"`
	UpdatedAt  time.Time       `json:"updated_at"`
	Quarantine *QuarantineInfo `json:"quarantine,omitempty"`
	Versions   []VersionInfo   `json:"versions"`
}

type AuditEvent struct {
	Sequence int       `json:"sequence"`
	At       time.Time `json:"at"`
	Action   Action    `json:"action"`
	Actor    string    `json:"actor"`
	Package  string    `json:"package"`
	Version  string    `json:"version,omitempty"`
	Reason   string    `json:"reason,omitempty"`
}

type Archive struct {
	Version  string
	Filename string
	SHA256   string
	Data     []byte
}

type EvidenceManifest struct {
	Schema     string      `json:"schema"`
	ExportedAt time.Time   `json:"exported_at"`
	ExportedBy string      `json:"exported_by"`
	Package    PackageInfo `json:"package"`
}

type EvidenceBundle struct {
	Manifest EvidenceManifest
	Audit    []AuditEvent
	Archives map[string][]byte
}
