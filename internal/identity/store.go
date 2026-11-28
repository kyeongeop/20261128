package identity

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"enterpriseidentity/internal/samlmeta"
)

const stateVersion = 1

type persistedState struct {
	Version        int                       `json:"version"`
	Configurations map[string]*Configuration `json:"configurations"`
}

// Store keeps SAML configurations in memory and optionally persists them as JSON.
type Store struct {
	mu    sync.Mutex
	path  string
	state persistedState
	now   func() time.Time
}

func NewStore(path string, now func() time.Time) (*Store, error) {
	if now == nil {
		now = time.Now
	}
	store := &Store{
		path: path,
		now:  now,
		state: persistedState{
			Version:        stateVersion,
			Configurations: make(map[string]*Configuration),
		},
	}
	if path == "" {
		return store, nil
	}

	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return store, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read identity state: %w", err)
	}
	if err := json.Unmarshal(data, &store.state); err != nil {
		return nil, fmt.Errorf("decode identity state: %w", err)
	}
	if store.state.Configurations == nil {
		store.state.Configurations = make(map[string]*Configuration)
	}
	if store.state.Version == 0 {
		store.state.Version = stateVersion
	}
	return store, nil
}

func (s *Store) Import(metadata *samlmeta.Metadata) (ImportResult, error) {
	if metadata == nil {
		return ImportResult{}, errors.New("metadata is required")
	}
	if metadata.EntityID == "" {
		return ImportResult{}, errors.New("metadata entityID is required")
	}
	if len(metadata.SigningCerts) == 0 {
		return ImportResult{}, errors.New("metadata signing certificate is required")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now().UTC()
	entityID := metadata.EntityID
	configuration, exists := s.state.Configurations[entityID]
	if !exists {
		configuration = &Configuration{
			EntityID:  entityID,
			CreatedAt: now,
		}
		s.state.Configurations[entityID] = configuration
	}

	existingCount := len(configuration.Certificates)
	added := mergeCertificates(configuration, metadata.SigningCerts, now)
	configuration.MetadataValidUntil = cloneTime(metadata.ValidUntil)
	configuration.CacheDuration = metadata.CacheDuration
	configuration.SingleSignOn = cloneEndpoints(metadata.SingleSignOn)
	configuration.SingleLogout = cloneEndpoints(metadata.SingleLogout)
	configuration.UpdatedAt = now
	refreshConfiguration(configuration, now)

	result := ImportResult{
		Created:              !exists,
		ImportedAt:           now,
		AddedCertificates:    added,
		RetainedCertificates: existingCount,
		CertificateOverlap:   activeCertificateCount(configuration) > 1,
		Configuration:        configurationView(configuration, now),
	}
	if err := s.saveLocked(); err != nil {
		return ImportResult{}, err
	}
	return result, nil
}

func mergeCertificates(configuration *Configuration, incoming []samlmeta.SigningCertificate, now time.Time) int {
	byFingerprint := make(map[string]int, len(configuration.Certificates))
	for i := range configuration.Certificates {
		cert := &configuration.Certificates[i]
		byFingerprint[cert.FingerprintSHA256] = i
	}

	added := 0
	for _, source := range incoming {
		certificate := Certificate{
			ID:                source.FingerprintSHA256,
			FingerprintSHA256: source.FingerprintSHA256,
			Subject:           source.Subject,
			Issuer:            source.Issuer,
			NotBefore:         source.NotBefore.UTC(),
			NotAfter:          source.NotAfter.UTC(),
			AddedAt:           now,
			DERBase64:         source.DERBase64,
		}
		if index, ok := byFingerprint[source.FingerprintSHA256]; ok {
			existing := &configuration.Certificates[index]
			existing.Subject = certificate.Subject
			existing.Issuer = certificate.Issuer
			existing.NotBefore = certificate.NotBefore
			existing.NotAfter = certificate.NotAfter
			existing.DERBase64 = certificate.DERBase64
			continue
		}
		byFingerprint[source.FingerprintSHA256] = len(configuration.Certificates)
		configuration.Certificates = append(configuration.Certificates, certificate)
		added++
	}
	return added
}

// List refreshes expiration state and returns all configurations sorted by entity ID.
func (s *Store) List() ([]ConfigurationView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now().UTC()
	changed := false
	for _, configuration := range s.state.Configurations {
		if refreshConfiguration(configuration, now) {
			changed = true
		}
	}
	if changed {
		if err := s.saveLocked(); err != nil {
			return nil, err
		}
	}

	entityIDs := make([]string, 0, len(s.state.Configurations))
	for entityID := range s.state.Configurations {
		entityIDs = append(entityIDs, entityID)
	}
	sort.Strings(entityIDs)

	views := make([]ConfigurationView, 0, len(entityIDs))
	for _, entityID := range entityIDs {
		views = append(views, configurationView(s.state.Configurations[entityID], now))
	}
	return views, nil
}

// Get returns one configuration by entity ID.
func (s *Store) Get(entityID string) (ConfigurationView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now().UTC()
	configuration, ok := s.state.Configurations[entityID]
	if !ok {
		return ConfigurationView{}, fmt.Errorf("SAML configuration %q not found", entityID)
	}
	if refreshConfiguration(configuration, now) {
		if err := s.saveLocked(); err != nil {
			return ConfigurationView{}, err
		}
	}
	return configurationView(configuration, now), nil
}

// Refresh updates expiration state for every configuration. It is called by the
// service ticker and by read/import operations that must observe the current clock.
func (s *Store) Refresh() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now().UTC()
	changed := false
	for _, configuration := range s.state.Configurations {
		if refreshConfiguration(configuration, now) {
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return s.saveLocked()
}

// AcceptsCertificate reports whether a fingerprint is trusted at the current time.
func (s *Store) AcceptsCertificate(entityID, fingerprint string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	configuration, ok := s.state.Configurations[entityID]
	if !ok {
		return false, fmt.Errorf("SAML configuration %q not found", entityID)
	}
	now := s.now().UTC()
	if refreshConfiguration(configuration, now) {
		if err := s.saveLocked(); err != nil {
			return false, err
		}
	}
	for _, certificate := range configuration.Certificates {
		if certificate.FingerprintSHA256 == fingerprint && certificate.Enabled {
			return true, nil
		}
	}
	return false, nil
}

func refreshConfiguration(configuration *Configuration, now time.Time) bool {
	changed := false
	for i := range configuration.Certificates {
		if refreshCertificate(&configuration.Certificates[i], now) {
			changed = true
		}
	}
	return changed
}

func refreshCertificate(certificate *Certificate, now time.Time) bool {
	previousStatus := certificate.Status
	previousEnabled := certificate.Enabled
	previousDisabledAt := certificate.DisabledAt

	switch {
	case now.Before(certificate.NotBefore):
		certificate.Status = CertificatePending
		certificate.Enabled = false
		certificate.DisabledAt = nil
	case !now.Before(certificate.NotAfter):
		certificate.Status = CertificateExpired
		certificate.Enabled = false
		disabledAt := certificate.NotAfter.UTC()
		certificate.DisabledAt = &disabledAt
	default:
		certificate.Status = CertificateActive
		certificate.Enabled = true
		certificate.DisabledAt = nil
	}

	changed := previousStatus != certificate.Status || previousEnabled != certificate.Enabled
	if previousDisabledAt == nil || certificate.DisabledAt == nil {
		changed = changed || (previousDisabledAt == nil) != (certificate.DisabledAt == nil)
	} else {
		changed = changed || !previousDisabledAt.Equal(*certificate.DisabledAt)
	}
	if changed {
		certificate.ID = certificate.FingerprintSHA256
	}
	return changed
}

func activeCertificateCount(configuration *Configuration) int {
	count := 0
	for _, certificate := range configuration.Certificates {
		if certificate.Enabled {
			count++
		}
	}
	return count
}

func configurationView(configuration *Configuration, now time.Time) ConfigurationView {
	certificates := make([]Certificate, len(configuration.Certificates))
	copy(certificates, configuration.Certificates)
	for i := range certificates {
		certificates[i].DisabledAt = cloneTime(certificates[i].DisabledAt)
	}
	metadataExpired := configuration.MetadataValidUntil != nil && !now.Before(*configuration.MetadataValidUntil)

	view := ConfigurationView{
		EntityID:           configuration.EntityID,
		MetadataValidUntil: cloneTime(configuration.MetadataValidUntil),
		MetadataExpired:    metadataExpired,
		CacheDuration:      configuration.CacheDuration,
		SingleSignOn:       cloneEndpoints(configuration.SingleSignOn),
		SingleLogout:       cloneEndpoints(configuration.SingleLogout),
		Certificates:       certificates,
		CreatedAt:          configuration.CreatedAt,
		UpdatedAt:          configuration.UpdatedAt,
	}
	view.Status, view.Enabled, view.ImpactScope = configurationHealth(configuration, metadataExpired)
	return view
}

func configurationHealth(configuration *Configuration, metadataExpired bool) (string, bool, ImpactScope) {
	impact := ImpactScope{
		AffectedUserScope:       "all_identity_provider_users",
		AffectedUserDescription: "所有通过该身份提供方进行企业单点登录的用户",
	}
	for _, endpoint := range configuration.SingleSignOn {
		impact.SingleSignOnEndpoints = append(impact.SingleSignOnEndpoints, endpoint.Location)
	}
	for _, endpoint := range configuration.SingleLogout {
		impact.SingleLogoutEndpoints = append(impact.SingleLogoutEndpoints, endpoint.Location)
	}
	if len(configuration.SingleSignOn) > 0 {
		impact.AffectedCapabilities = append(impact.AffectedCapabilities, "saml_sso")
	}
	if len(configuration.SingleLogout) > 0 {
		impact.AffectedCapabilities = append(impact.AffectedCapabilities, "saml_slo")
	}

	for _, certificate := range configuration.Certificates {
		switch certificate.Status {
		case CertificateActive:
			impact.ActiveCertificateIDs = append(impact.ActiveCertificateIDs, certificate.ID)
		case CertificatePending:
			impact.PendingCertificateIDs = append(impact.PendingCertificateIDs, certificate.ID)
		case CertificateExpired:
			impact.ExpiredCertificateIDs = append(impact.ExpiredCertificateIDs, certificate.ID)
		}
	}

	active := len(impact.ActiveCertificateIDs)
	pending := len(impact.PendingCertificateIDs)
	expired := len(impact.ExpiredCertificateIDs)
	switch {
	case active == 0:
		impact.Level = "full"
		impact.Summary = "当前没有有效签名证书，SAML 登录与单点登出已自动停用。"
		return "unavailable", false, impact
	case expired > 0:
		impact.Level = "partial"
		impact.Summary = fmt.Sprintf(
			"已自动停用 %d 张过期签名证书；仍有 %d 张有效证书，登录可用。依赖旧证书的系统需完成轮换。",
			expired, active,
		)
		return "degraded", true, impact
	case metadataExpired:
		impact.Level = "partial"
		impact.Summary = "SAML 元数据已超过 validUntil，但仍有有效签名证书；请尽快重新导入元数据。"
		return "stale", true, impact
	case active > 1:
		impact.Level = "none"
		impact.Summary = fmt.Sprintf(
			"证书重叠期：同时接受 %d 张有效签名证书；旧证书将在各自到期后自动停用。",
			active,
		)
		return "overlap", true, impact
	default:
		impact.Level = "none"
		if pending > 0 {
			impact.Summary = fmt.Sprintf("配置正常，当前使用 1 张有效签名证书，另有 %d 张待启用证书。", pending)
		} else {
			impact.Summary = "配置正常，当前使用 1 张有效签名证书。"
		}
		return "healthy", true, impact
	}
}

func cloneEndpoints(endpoints []samlmeta.Endpoint) []samlmeta.Endpoint {
	if endpoints == nil {
		return nil
	}
	result := make([]samlmeta.Endpoint, len(endpoints))
	copy(result, endpoints)
	return result
}

func cloneTime(value *time.Time) *time.Time {
	if value == nil {
		return nil
	}
	copy := value.UTC()
	return &copy
}

func (s *Store) saveLocked() error {
	if s.path == "" {
		return nil
	}
	s.state.Version = stateVersion
	data, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return fmt.Errorf("encode identity state: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return fmt.Errorf("create identity state directory: %w", err)
	}

	temp, err := os.CreateTemp(filepath.Dir(s.path), ".saml-state-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary identity state: %w", err)
	}
	tempName := temp.Name()
	defer os.Remove(tempName)

	if err := temp.Chmod(0o600); err != nil {
		temp.Close()
		return fmt.Errorf("secure identity state: %w", err)
	}
	if _, err := temp.Write(data); err != nil {
		temp.Close()
		return fmt.Errorf("write identity state: %w", err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("close identity state: %w", err)
	}
	if err := os.Rename(tempName, s.path); err != nil {
		return fmt.Errorf("replace identity state: %w", err)
	}
	return nil
}
