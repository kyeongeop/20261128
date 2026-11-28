package registration

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"sync"
	"time"

	"local-tls-gateway/internal/pki"
)

var (
	servicePattern = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,62})$`)
	purposePattern = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9._:-]{0,63})$`)
)

// Manager owns invitations and challenges in memory. Callers should keep the
// process alive long enough to complete registration; no external database is
// required.
type Manager struct {
	mu           sync.Mutex
	authority    *pki.Authority
	invitations  map[[sha256.Size]byte]*invitationRecord
	now          func() time.Time
	challengeTTL time.Duration
}

type invitationRecord struct {
	invitation Invitation
	certTTL    time.Duration
	challenge  *Challenge
}

// Option customizes a Manager.
type Option func(*Manager)

// WithClock replaces the clock, primarily for deterministic expiry tests.
func WithClock(now func() time.Time) Option {
	return func(manager *Manager) {
		if now != nil {
			manager.now = now
		}
	}
}

// WithChallengeTTL changes how long a challenge remains valid.
func WithChallengeTTL(ttl time.Duration) Option {
	return func(manager *Manager) {
		if ttl > 0 {
			manager.challengeTTL = ttl
		}
	}
}

// NewManager creates an in-memory registration manager.
func NewManager(authority *pki.Authority, options ...Option) (*Manager, error) {
	if authority == nil {
		return nil, errors.New("certificate authority is required")
	}
	manager := &Manager{
		authority:    authority,
		invitations:  make(map[[sha256.Size]byte]*invitationRecord),
		now:          time.Now,
		challengeTTL: DefaultChallengeTTL,
	}
	for _, option := range options {
		option(manager)
	}
	return manager, nil
}

// CreateInvitation returns the raw invitation token exactly once. Only its
// SHA-256 hash is retained in memory.
func (m *Manager) CreateInvitation(request InvitationRequest) (Invitation, error) {
	if !servicePattern.MatchString(request.Service) {
		return Invitation{}, fmt.Errorf("%w: service must match %s", ErrInvitationInvalid, servicePattern)
	}
	if !purposePattern.MatchString(request.Purpose) {
		return Invitation{}, fmt.Errorf("%w: purpose must match %s", ErrInvitationInvalid, purposePattern)
	}
	if request.ValidFor <= 0 || request.ValidFor > MaxCertificateTTL {
		return Invitation{}, fmt.Errorf("%w: invitation validity must be between 0 and %s", ErrInvitationInvalid, MaxCertificateTTL)
	}

	certTTL := request.CertificateTTL
	if certTTL == 0 {
		certTTL = DefaultCertificateTTL
	}
	if certTTL <= 0 {
		return Invitation{}, fmt.Errorf("%w: certificate validity must be positive", ErrInvitationInvalid)
	}
	if certTTL > request.ValidFor {
		certTTL = request.ValidFor
	}

	token, err := randomToken(32)
	if err != nil {
		return Invitation{}, err
	}
	id, err := randomToken(16)
	if err != nil {
		return Invitation{}, err
	}
	now := m.now().UTC()
	invitation := Invitation{
		ID:             id,
		Token:          token,
		Service:        request.Service,
		Purpose:        request.Purpose,
		ExpiresAt:      now.Add(request.ValidFor),
		CertificateTTL: certTTL,
	}
	hash := sha256.Sum256([]byte(token))

	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.invitations[hash]; exists {
		return Invitation{}, errors.New("generated invitation token collision")
	}
	m.invitations[hash] = &invitationRecord{
		invitation: invitation,
		certTTL:    certTTL,
	}
	return invitation, nil
}

// CreateChallenge validates the invitation and returns a short-lived nonce.
// Repeated calls while the original challenge is valid return the same
// challenge.
func (m *Manager) CreateChallenge(token string) (Challenge, error) {
	if token == "" {
		return Challenge{}, ErrInvitationNotFound
	}
	hash := sha256.Sum256([]byte(token))

	m.mu.Lock()
	defer m.mu.Unlock()

	record, err := m.activeRecord(hash)
	if err != nil {
		return Challenge{}, err
	}
	now := m.now().UTC()
	if record.challenge != nil && now.Before(record.challenge.ExpiresAt) {
		return copyChallenge(*record.challenge), nil
	}

	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return Challenge{}, fmt.Errorf("generate challenge nonce: %w", err)
	}
	id, err := randomToken(16)
	if err != nil {
		return Challenge{}, err
	}
	expiresAt := now.Add(m.challengeTTL)
	if expiresAt.After(record.invitation.ExpiresAt) {
		expiresAt = record.invitation.ExpiresAt
	}
	record.challenge = &Challenge{ID: id, Nonce: nonce, ExpiresAt: expiresAt}
	return copyChallenge(*record.challenge), nil
}

// Register verifies proof of possession and atomically consumes the
// invitation. A failed verification does not consume the invitation.
func (m *Manager) Register(request RegistrationRequest) (CertificateBundle, error) {
	if request.Token == "" {
		return CertificateBundle{}, ErrInvitationNotFound
	}
	if request.ChallengeID == "" {
		return CertificateBundle{}, ErrChallengeNotFound
	}
	if len(request.CSR) == 0 {
		return CertificateBundle{}, fmt.Errorf("%w: CSR is empty", ErrInvalidCSR)
	}
	if len(request.Signature) == 0 {
		return CertificateBundle{}, fmt.Errorf("%w: signature is empty", ErrInvalidSignature)
	}

	hash := sha256.Sum256([]byte(request.Token))
	m.mu.Lock()
	record, err := m.activeRecord(hash)
	if err != nil {
		m.mu.Unlock()
		return CertificateBundle{}, err
	}
	challenge := record.challenge
	if challenge == nil || challenge.ID != request.ChallengeID {
		m.mu.Unlock()
		return CertificateBundle{}, ErrChallengeNotFound
	}
	if !m.now().UTC().Before(challenge.ExpiresAt) {
		m.mu.Unlock()
		return CertificateBundle{}, ErrChallengeExpired
	}
	challengeCopy := copyChallenge(*challenge)
	invitation := record.invitation
	certTTL := record.certTTL
	m.mu.Unlock()

	csr, err := x509.ParseCertificateRequest(request.CSR)
	if err != nil {
		return CertificateBundle{}, fmt.Errorf("%w: %v", ErrInvalidCSR, err)
	}
	if err := csr.CheckSignature(); err != nil {
		return CertificateBundle{}, fmt.Errorf("%w: %v", ErrInvalidCSR, err)
	}
	if csr.PublicKey == nil {
		return CertificateBundle{}, fmt.Errorf("%w: missing public key", ErrInvalidCSR)
	}
	if err := verifyChallengeSignature(csr.PublicKey, challengeCopy.ID, challengeCopy.Nonce, request.Signature); err != nil {
		return CertificateBundle{}, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	record, err = m.activeRecord(hash)
	if err != nil {
		return CertificateBundle{}, err
	}
	if record.challenge == nil || record.challenge.ID != request.ChallengeID ||
		!bytes.Equal(record.challenge.Nonce, challengeCopy.Nonce) {
		return CertificateBundle{}, ErrChallengeNotFound
	}

	now := m.now().UTC()
	if !now.Before(record.challenge.ExpiresAt) {
		return CertificateBundle{}, ErrChallengeExpired
	}
	invitation = record.invitation
	certTTL = record.certTTL
	notBefore := now.Add(-time.Minute)
	notAfter := now.Add(certTTL)
	if notAfter.After(invitation.ExpiresAt) {
		notAfter = invitation.ExpiresAt
	}
	if !notAfter.After(now) {
		return CertificateBundle{}, ErrInvitationExpired
	}
	certPEM, cert, err := m.authority.IssueClientCertificate(
		csr,
		invitation.Service,
		invitation.Purpose,
		notBefore,
		notAfter,
	)
	if err != nil {
		return CertificateBundle{}, err
	}
	if !pki.CertificateAllowsService(cert, invitation.Service) {
		return CertificateBundle{}, errors.New("issued certificate has an unexpected service identity")
	}

	usedAt := now
	record.invitation.UsedAt = &usedAt
	record.challenge = nil
	return CertificateBundle{
		CertificatePEM: certPEM,
		CAPEM:          m.authority.CertificatePEM(),
		Service:        invitation.Service,
		Purpose:        invitation.Purpose,
		NotBefore:      cert.NotBefore,
		NotAfter:       cert.NotAfter,
	}, nil
}

// activeRecord requires m.mu to be held.
func (m *Manager) activeRecord(hash [sha256.Size]byte) (*invitationRecord, error) {
	record, ok := m.invitations[hash]
	if !ok {
		return nil, ErrInvitationNotFound
	}
	if record.invitation.UsedAt != nil {
		return nil, ErrInvitationUsed
	}
	if !m.now().UTC().Before(record.invitation.ExpiresAt) {
		return nil, ErrInvitationExpired
	}
	return record, nil
}

func copyChallenge(challenge Challenge) Challenge {
	challenge.Nonce = append([]byte(nil), challenge.Nonce...)
	return challenge
}

func randomToken(size int) (string, error) {
	raw := make([]byte, size)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate random token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}
