package console

import "time"

const stateVersion = 1

const (
	CertificateValid        = "valid"
	CertificateExpiringSoon = "expiring_soon"
	CertificateExpired      = "expired"
	CertificateNotYetValid  = "not_yet_valid"
	CertificateInvalid      = "invalid"
	CertificateMissing      = "missing"
)

const (
	TrustTrusted    = "trusted"
	TrustAttention  = "attention"
	TrustUnverified = "unverified"
	TrustAtRisk     = "at_risk"
	TrustRevoked    = "revoked"
)

const (
	RiskCertificateMissing     = "certificate_missing"
	RiskCertificateExpired     = "certificate_expired"
	RiskCertificateExpiring    = "certificate_expiring_soon"
	RiskCertificateInvalid     = "certificate_invalid"
	RiskCertificateNotYetValid = "certificate_not_yet_valid"
	RiskNeverVerified          = "never_verified"
	RiskVerificationStale      = "verification_stale"
	RiskDeviceRevoked          = "device_revoked"
)

const (
	certificateRenewalWindow = 30 * 24 * time.Hour
	verificationMaxAge       = 90 * 24 * time.Hour
)

type User struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Email      string `json:"email"`
	MFAEnabled bool   `json:"mfa_enabled"`
}

type Certificate struct {
	PEM         string     `json:"pem,omitempty"`
	Fingerprint string     `json:"fingerprint,omitempty"`
	Subject     string     `json:"subject,omitempty"`
	Issuer      string     `json:"issuer,omitempty"`
	NotBefore   *time.Time `json:"not_before,omitempty"`
	NotAfter    *time.Time `json:"not_after,omitempty"`
	Status      string     `json:"status"`
}

type Device struct {
	ID               string      `json:"id"`
	UserID           string      `json:"user_id"`
	Name             string      `json:"name"`
	Platform         string      `json:"platform"`
	RegisteredAt     time.Time   `json:"registered_at"`
	LastVerifiedAt   *time.Time  `json:"last_verified_at,omitempty"`
	Certificate      Certificate `json:"certificate"`
	RiskFlags        []string    `json:"risk_flags,omitempty"`
	RevokedAt        *time.Time  `json:"revoked_at,omitempty"`
	RevocationReason string      `json:"revocation_reason,omitempty"`
}

type Session struct {
	ID         string     `json:"id"`
	UserID     string     `json:"user_id"`
	DeviceID   string     `json:"device_id"`
	CreatedAt  time.Time  `json:"created_at"`
	LastSeenAt time.Time  `json:"last_seen_at"`
	Active     bool       `json:"active"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
}

type PushCredential struct {
	ID        string     `json:"id"`
	UserID    string     `json:"user_id"`
	DeviceID  string     `json:"device_id"`
	Provider  string     `json:"provider"`
	TokenHint string     `json:"token_hint"`
	CreatedAt time.Time  `json:"created_at"`
	Active    bool       `json:"active"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
}

type State struct {
	Version         int              `json:"version"`
	Users           []User           `json:"users"`
	Devices         []Device         `json:"devices"`
	Sessions        []Session        `json:"sessions"`
	PushCredentials []PushCredential `json:"push_credentials"`
}

type RegisterDeviceInput struct {
	Name           string   `json:"name"`
	Platform       string   `json:"platform"`
	CertificatePEM string   `json:"certificate_pem"`
	RiskFlags      []string `json:"risk_flags"`
}

type VerifyDeviceInput struct {
	CertificatePEM string `json:"certificate_pem"`
}

type DeviceView struct {
	ID                     string     `json:"id"`
	UserID                 string     `json:"user_id"`
	Name                   string     `json:"name"`
	Platform               string     `json:"platform"`
	RegisteredAt           time.Time  `json:"registered_at"`
	LastVerifiedAt         *time.Time `json:"last_verified_at"`
	CertificateStatus      string     `json:"certificate_status"`
	CertificateFingerprint string     `json:"certificate_fingerprint,omitempty"`
	CertificateSubject     string     `json:"certificate_subject,omitempty"`
	CertificateIssuer      string     `json:"certificate_issuer,omitempty"`
	CertificateNotAfter    *time.Time `json:"certificate_not_after,omitempty"`
	RiskFlags              []string   `json:"risk_flags"`
	TrustStatus            string     `json:"trust_status"`
	RevokedAt              *time.Time `json:"revoked_at,omitempty"`
	RevocationReason       string     `json:"revocation_reason,omitempty"`
}

type RevokeResult struct {
	Device                 DeviceView `json:"device"`
	SessionsRevoked        int        `json:"sessions_revoked"`
	PushCredentialsRevoked int        `json:"push_credentials_revoked"`
}
