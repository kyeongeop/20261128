package repository

import "time"

type VerificationStatus string

const (
	StatusVerified   VerificationStatus = "verified"
	StatusFailed     VerificationStatus = "failed"
	StatusUnverified VerificationStatus = "unverified"
)

type Channel string

const (
	ChannelStable    Channel = "stable"
	ChannelCandidate Channel = "candidate"
)

// UnknownValue is rendered when the local provenance file omits a field.
const UnknownValue = "unknown"

type FileEvidence struct {
	Path   string `json:"path"`
	Type   string `json:"type"`
	Mode   int64  `json:"mode"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256,omitempty"`
}

type ArtifactEvidence struct {
	Filename string         `json:"filename"`
	Size     int64          `json:"size"`
	SHA256   string         `json:"sha256"`
	Files    []FileEvidence `json:"files"`
}

type Material struct {
	URI             string `json:"uri"`
	SHA256          string `json:"sha256"`
	DigestValid     bool   `json:"digest_valid"`
	ContentVerified bool   `json:"content_verified"`
}

type ProvenanceSummary struct {
	Present        bool       `json:"present"`
	BuilderID      string     `json:"builder_id"`
	BuilderTrusted bool       `json:"builder_trusted"`
	Materials      []Material `json:"materials"`
	ArtifactSHA256 string     `json:"artifact_sha256"`
	SubjectName    string     `json:"subject_name,omitempty"`
	MissingFields  []string   `json:"missing_fields,omitempty"`
}

type Verification struct {
	Status            VerificationStatus `json:"status"`
	Channel           Channel            `json:"channel"`
	CheckedAt         time.Time          `json:"checked_at"`
	BuilderVerified   bool               `json:"builder_verified"`
	ArtifactVerified  bool               `json:"artifact_verified"`
	MaterialsVerified bool               `json:"materials_verified"`
	Problems          []string           `json:"problems,omitempty"`
}

type VersionInfo struct {
	Name         string            `json:"name"`
	Version      string            `json:"version"`
	PublishedAt  time.Time         `json:"published_at"`
	PublishedBy  string            `json:"published_by"`
	Artifact     ArtifactEvidence  `json:"artifact"`
	Provenance   ProvenanceSummary `json:"provenance"`
	Verification Verification      `json:"verification"`
	Channel      Channel           `json:"channel"`
}

type PackageInfo struct {
	Name         string        `json:"name"`
	CreatedAt    time.Time     `json:"created_at"`
	UpdatedAt    time.Time     `json:"updated_at"`
	LatestStable string        `json:"latest_stable,omitempty"`
	Versions     []VersionInfo `json:"versions"`
}

type StableRelease struct {
	Package     string    `json:"package"`
	Version     string    `json:"version"`
	PublishedAt time.Time `json:"published_at"`
	Artifact    string    `json:"artifact_sha256"`
	BuilderID   string    `json:"builder_id"`
	ReleaseURL  string    `json:"release_url"`
}
