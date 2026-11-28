package identity

import (
	"time"

	"enterpriseidentity/internal/samlmeta"
)

type CertificateStatus string

const (
	CertificatePending CertificateStatus = "pending"
	CertificateActive  CertificateStatus = "active"
	CertificateExpired CertificateStatus = "expired"
)

// Certificate is a trust certificate retained by a SAML configuration.
type Certificate struct {
	ID                string            `json:"id"`
	FingerprintSHA256 string            `json:"fingerprint_sha256"`
	Subject           string            `json:"subject"`
	Issuer            string            `json:"issuer"`
	NotBefore         time.Time         `json:"not_before"`
	NotAfter          time.Time         `json:"not_after"`
	Status            CertificateStatus `json:"status"`
	Enabled           bool              `json:"enabled"`
	AddedAt           time.Time         `json:"added_at"`
	DisabledAt        *time.Time        `json:"disabled_at,omitempty"`
	DERBase64         string            `json:"der_base64,omitempty"`
}

// Configuration is the persisted SAML identity-provider configuration.
type Configuration struct {
	EntityID           string              `json:"entity_id"`
	MetadataValidUntil *time.Time          `json:"metadata_valid_until,omitempty"`
	CacheDuration      string              `json:"cache_duration,omitempty"`
	SingleSignOn       []samlmeta.Endpoint `json:"single_sign_on"`
	SingleLogout       []samlmeta.Endpoint `json:"single_logout"`
	Certificates       []Certificate       `json:"certificates"`
	CreatedAt          time.Time           `json:"created_at"`
	UpdatedAt          time.Time           `json:"updated_at"`
}

// ImpactScope describes what stops working when a configuration has no trusted
// signing certificate, and what remains affected during certificate rotation.
type ImpactScope struct {
	Level                   string   `json:"level"`
	Summary                 string   `json:"summary"`
	AffectedUserScope       string   `json:"affected_user_scope"`
	AffectedUserDescription string   `json:"affected_user_description"`
	AffectedCapabilities    []string `json:"affected_capabilities"`
	SingleSignOnEndpoints   []string `json:"single_sign_on_endpoints"`
	SingleLogoutEndpoints   []string `json:"single_logout_endpoints"`
	ActiveCertificateIDs    []string `json:"active_certificate_ids"`
	PendingCertificateIDs   []string `json:"pending_certificate_ids"`
	ExpiredCertificateIDs   []string `json:"expired_certificate_ids"`
}

// ConfigurationView is the console-safe representation of a configuration.
type ConfigurationView struct {
	EntityID           string              `json:"entity_id"`
	MetadataValidUntil *time.Time          `json:"metadata_valid_until,omitempty"`
	MetadataExpired    bool                `json:"metadata_expired"`
	CacheDuration      string              `json:"cache_duration,omitempty"`
	SingleSignOn       []samlmeta.Endpoint `json:"single_sign_on"`
	SingleLogout       []samlmeta.Endpoint `json:"single_logout"`
	Certificates       []Certificate       `json:"certificates"`
	Status             string              `json:"status"`
	Enabled            bool                `json:"enabled"`
	ImpactScope        ImpactScope         `json:"impact_scope"`
	CreatedAt          time.Time           `json:"created_at"`
	UpdatedAt          time.Time           `json:"updated_at"`
}

// ImportResult reports how metadata changed the trust set.
type ImportResult struct {
	Created              bool              `json:"created"`
	ImportedAt           time.Time         `json:"imported_at"`
	AddedCertificates    int               `json:"added_certificates"`
	RetainedCertificates int               `json:"retained_certificates"`
	CertificateOverlap   bool              `json:"certificate_overlap"`
	Configuration        ConfigurationView `json:"configuration"`
}
