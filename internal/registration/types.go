package registration

import (
	"errors"
	"time"
)

const (
	DefaultChallengeTTL   = 2 * time.Minute
	DefaultCertificateTTL = 24 * time.Hour
	MaxCertificateTTL     = 365 * 24 * time.Hour
)

var (
	ErrInvitationNotFound = errors.New("invitation not found")
	ErrInvitationExpired  = errors.New("invitation expired")
	ErrInvitationUsed     = errors.New("invitation already used")
	ErrInvitationInvalid  = errors.New("invalid invitation request")
	ErrChallengeNotFound  = errors.New("challenge not found")
	ErrChallengeExpired   = errors.New("challenge expired")
	ErrInvalidCSR         = errors.New("invalid certificate request")
	ErrInvalidSignature   = errors.New("invalid challenge signature")
)

// InvitationRequest describes a one-time enrollment invitation. ValidFor sets
// both the invitation deadline and the maximum issued certificate lifetime.
// CertificateTTL may shorten, but never extend, that lifetime.
type InvitationRequest struct {
	Service        string
	Purpose        string
	ValidFor       time.Duration
	CertificateTTL time.Duration
}

// Invitation is returned when an invitation is created. Token is shown only
// once and is not persisted by the in-memory store.
type Invitation struct {
	ID             string        `json:"id"`
	Token          string        `json:"token,omitempty"`
	Service        string        `json:"service"`
	Purpose        string        `json:"purpose"`
	ExpiresAt      time.Time     `json:"expires_at"`
	CertificateTTL time.Duration `json:"-"`
	UsedAt         *time.Time    `json:"used_at,omitempty"`
}

// Challenge proves control of the private key that will be in the CSR.
type Challenge struct {
	ID        string    `json:"challenge_id"`
	Nonce     []byte    `json:"nonce"`
	ExpiresAt time.Time `json:"expires_at"`
}

// RegistrationRequest is submitted after signing the challenge with the
// private key belonging to CSR.
type RegistrationRequest struct {
	Token       string
	ChallengeID string
	CSR         []byte
	Signature   []byte
}

// CertificateBundle is the result of a successful registration.
type CertificateBundle struct {
	CertificatePEM []byte
	CAPEM          []byte
	Service        string
	Purpose        string
	NotBefore      time.Time
	NotAfter       time.Time
}
