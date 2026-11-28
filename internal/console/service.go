package console

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

var (
	ErrUserNotFound   = errors.New("user not found")
	ErrDeviceNotFound = errors.New("device not found")
	ErrForbidden      = errors.New("device does not belong to the current user")
	ErrDeviceRevoked  = errors.New("device is already revoked")
	ErrValidation     = errors.New("invalid input")
)

type Option func(*Service)

func WithClock(clock func() time.Time) Option {
	return func(service *Service) {
		if clock != nil {
			service.now = clock
		}
	}
}

type Service struct {
	mu    sync.RWMutex
	path  string
	state State
	now   func() time.Time
}

func Open(path string, options ...Option) (*Service, error) {
	state, err := loadState(path)
	if err != nil {
		return nil, err
	}
	return newService(path, state, options...), nil
}

func NewService(path string, state State, options ...Option) (*Service, error) {
	if state.Version == 0 {
		state.Version = stateVersion
	}
	normalizeState(&state)
	if err := saveState(path, state); err != nil {
		return nil, err
	}
	return newService(path, state, options...), nil
}

func newService(path string, state State, options ...Option) *Service {
	service := &Service{
		path:  path,
		state: state,
		now:   func() time.Time { return time.Now().UTC() },
	}
	for _, option := range options {
		option(service)
	}
	return service
}

func (s *Service) User(id string) (User, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, user := range s.state.Users {
		if user.ID == id {
			return user, true
		}
	}
	return User{}, false
}

func (s *Service) ListDevices(userID string) ([]DeviceView, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.hasUserLocked(userID) {
		return nil, ErrUserNotFound
	}

	now := s.now().UTC()
	devices := make([]DeviceView, 0)
	for _, device := range s.state.Devices {
		if device.UserID == userID {
			devices = append(devices, deviceView(device, now))
		}
	}
	sort.SliceStable(devices, func(i, j int) bool {
		iRevoked := devices[i].RevokedAt != nil
		jRevoked := devices[j].RevokedAt != nil
		if iRevoked != jRevoked {
			return !iRevoked
		}
		return devices[i].RegisteredAt.After(devices[j].RegisteredAt)
	})
	return devices, nil
}

func (s *Service) RegisterDevice(userID string, input RegisterDeviceInput) (DeviceView, error) {
	if err := validateRegisterInput(&input); err != nil {
		return DeviceView{}, err
	}

	now := s.now().UTC()
	var certificate Certificate
	if strings.TrimSpace(input.CertificatePEM) == "" {
		certificate = Certificate{Status: CertificateMissing}
	} else {
		parsed, err := parseCertificatePEM(input.CertificatePEM, now)
		if err != nil {
			return DeviceView{}, fmt.Errorf("%w: %v", ErrValidation, err)
		}
		certificate = parsed
	}

	id, err := randomID("dev_")
	if err != nil {
		return DeviceView{}, fmt.Errorf("generate device id: %w", err)
	}
	device := Device{
		ID:           id,
		UserID:       userID,
		Name:         strings.TrimSpace(input.Name),
		Platform:     strings.TrimSpace(input.Platform),
		RegisteredAt: now,
		Certificate:  certificate,
		RiskFlags:    cleanRiskFlags(input.RiskFlags),
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.hasUserLocked(userID) {
		return DeviceView{}, ErrUserNotFound
	}
	next := cloneState(s.state)
	next.Devices = append(next.Devices, device)
	if err := saveState(s.path, next); err != nil {
		return DeviceView{}, err
	}
	s.state = next
	return deviceView(device, now), nil
}

func (s *Service) VerifyDevice(userID, deviceID string, input VerifyDeviceInput) (DeviceView, error) {
	now := s.now().UTC()

	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.hasUserLocked(userID) {
		return DeviceView{}, ErrUserNotFound
	}
	index := s.deviceIndexLocked(deviceID)
	if index < 0 {
		return DeviceView{}, ErrDeviceNotFound
	}
	if s.state.Devices[index].UserID != userID {
		return DeviceView{}, ErrForbidden
	}
	if s.state.Devices[index].RevokedAt != nil {
		return DeviceView{}, ErrDeviceRevoked
	}

	next := cloneState(s.state)
	device := &next.Devices[index]
	if strings.TrimSpace(input.CertificatePEM) != "" {
		certificate, err := parseCertificatePEM(input.CertificatePEM, now)
		if err != nil {
			return DeviceView{}, fmt.Errorf("%w: %v", ErrValidation, err)
		}
		device.Certificate = certificate
	}
	verifiedAt := now
	device.LastVerifiedAt = &verifiedAt
	if err := saveState(s.path, next); err != nil {
		return DeviceView{}, err
	}
	s.state = next
	return deviceView(*device, now), nil
}

func (s *Service) RevokeDevice(userID, deviceID, reason string) (RevokeResult, error) {
	now := s.now().UTC()
	reason = strings.TrimSpace(reason)
	if len(reason) > 300 {
		return RevokeResult{}, fmt.Errorf("%w: revocation reason is too long", ErrValidation)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.hasUserLocked(userID) {
		return RevokeResult{}, ErrUserNotFound
	}
	index := s.deviceIndexLocked(deviceID)
	if index < 0 {
		return RevokeResult{}, ErrDeviceNotFound
	}
	if s.state.Devices[index].UserID != userID {
		return RevokeResult{}, ErrForbidden
	}

	next := cloneState(s.state)
	result := RevokeResult{}
	device := &next.Devices[index]
	if device.RevokedAt == nil {
		revokedAt := now
		device.RevokedAt = &revokedAt
		device.RevocationReason = reason
	}
	for i := range next.Sessions {
		session := &next.Sessions[i]
		if session.DeviceID != deviceID || !session.Active {
			continue
		}
		revokedAt := now
		session.Active = false
		session.RevokedAt = &revokedAt
		result.SessionsRevoked++
	}
	for i := range next.PushCredentials {
		credential := &next.PushCredentials[i]
		if credential.DeviceID != deviceID || !credential.Active {
			continue
		}
		revokedAt := now
		credential.Active = false
		credential.RevokedAt = &revokedAt
		result.PushCredentialsRevoked++
	}
	if err := saveState(s.path, next); err != nil {
		return RevokeResult{}, err
	}
	s.state = next
	result.Device = deviceView(*device, now)
	return result, nil
}

func (s *Service) hasUserLocked(userID string) bool {
	for _, user := range s.state.Users {
		if user.ID == userID {
			return true
		}
	}
	return false
}

func (s *Service) deviceIndexLocked(deviceID string) int {
	for i := range s.state.Devices {
		if s.state.Devices[i].ID == deviceID {
			return i
		}
	}
	return -1
}

func deviceView(device Device, now time.Time) DeviceView {
	certificateStatus, fingerprint, subject, issuer, notAfter := certificateView(device.Certificate, now)
	risks, trustStatus := assessDevice(device, certificateStatus, now)
	return DeviceView{
		ID:                     device.ID,
		UserID:                 device.UserID,
		Name:                   device.Name,
		Platform:               device.Platform,
		RegisteredAt:           device.RegisteredAt,
		LastVerifiedAt:         cloneTime(device.LastVerifiedAt),
		CertificateStatus:      certificateStatus,
		CertificateFingerprint: fingerprint,
		CertificateSubject:     subject,
		CertificateIssuer:      issuer,
		CertificateNotAfter:    notAfter,
		RiskFlags:              risks,
		TrustStatus:            trustStatus,
		RevokedAt:              cloneTime(device.RevokedAt),
		RevocationReason:       device.RevocationReason,
	}
}

func assessDevice(device Device, certificateStatus string, now time.Time) ([]string, string) {
	flags := make(map[string]struct{}, len(device.RiskFlags)+7)
	for _, flag := range device.RiskFlags {
		flags[flag] = struct{}{}
	}
	switch certificateStatus {
	case CertificateMissing:
		flags[RiskCertificateMissing] = struct{}{}
	case CertificateExpired:
		flags[RiskCertificateExpired] = struct{}{}
	case CertificateExpiringSoon:
		flags[RiskCertificateExpiring] = struct{}{}
	case CertificateInvalid:
		flags[RiskCertificateInvalid] = struct{}{}
	case CertificateNotYetValid:
		flags[RiskCertificateNotYetValid] = struct{}{}
	}
	if device.LastVerifiedAt == nil {
		flags[RiskNeverVerified] = struct{}{}
	} else if now.Sub(*device.LastVerifiedAt) > verificationMaxAge {
		flags[RiskVerificationStale] = struct{}{}
	}
	if device.RevokedAt != nil {
		flags[RiskDeviceRevoked] = struct{}{}
	}

	risks := make([]string, 0, len(flags))
	for flag := range flags {
		risks = append(risks, flag)
	}
	sort.Strings(risks)

	if device.RevokedAt != nil {
		return risks, TrustRevoked
	}
	for _, flag := range risks {
		switch flag {
		case RiskCertificateExpired, RiskCertificateInvalid, RiskCertificateNotYetValid:
			return risks, TrustAtRisk
		case RiskCertificateMissing, RiskCertificateExpiring, RiskNeverVerified, RiskVerificationStale:
		default:
			return risks, TrustAtRisk
		}
	}
	if certificateStatus == CertificateMissing || device.LastVerifiedAt == nil {
		return risks, TrustUnverified
	}
	for _, flag := range risks {
		if flag == RiskCertificateExpiring || flag == RiskVerificationStale {
			return risks, TrustAttention
		}
	}
	return risks, TrustTrusted
}

func validateRegisterInput(input *RegisterDeviceInput) error {
	input.Name = strings.TrimSpace(input.Name)
	input.Platform = strings.TrimSpace(input.Platform)
	if input.Name == "" || len(input.Name) > 120 {
		return fmt.Errorf("%w: device name must be between 1 and 120 characters", ErrValidation)
	}
	if len(input.Platform) > 80 {
		return fmt.Errorf("%w: platform must be at most 80 characters", ErrValidation)
	}
	if len(input.CertificatePEM) > 64*1024 {
		return fmt.Errorf("%w: certificate is too large", ErrValidation)
	}
	for _, flag := range input.RiskFlags {
		trimmed := strings.TrimSpace(flag)
		if trimmed == "" || len(trimmed) > 64 {
			return fmt.Errorf("%w: risk flags must be between 1 and 64 characters", ErrValidation)
		}
	}
	input.RiskFlags = cleanRiskFlags(input.RiskFlags)
	return nil
}

func cleanRiskFlags(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func randomID(prefix string) (string, error) {
	bytes := make([]byte, 12)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(bytes), nil
}
