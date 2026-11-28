package certver

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var ErrNoActiveVersion = errors.New("no active certificate version")

// Manager owns the active certificate on one node. Updates are persisted
// before becoming visible to TLS handshakes, and archived versions remain
// available for targeted rollback.
type Manager struct {
	dir     string
	mu      sync.RWMutex
	current Snapshot
	cert    atomic.Pointer[tls.Certificate]
}

type persistedState struct {
	Version     string    `json:"version"`
	EffectiveAt time.Time `json:"effective_at"`
}

// OpenManager loads the persisted active version, if one exists.
func OpenManager(dir string) (*Manager, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("certificate directory is required")
	}
	m := &Manager{dir: dir}
	if err := os.MkdirAll(m.versionsDir(), 0o700); err != nil {
		return nil, fmt.Errorf("create certificate directory: %w", err)
	}

	state, err := readState(m.statePath())
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	version, err := m.loadArchived(state.Version, time.Now())
	if err != nil {
		return nil, fmt.Errorf("load persisted certificate %s: %w", state.Version, err)
	}
	version.EffectiveAt = state.EffectiveAt.UTC()
	m.current = version.Copy()
	m.cert.Store(&version.Certificate)
	return m, nil
}

// Active returns the current certificate snapshot.
func (m *Manager) Active() (Snapshot, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.current.Version == "" {
		return Snapshot{}, false
	}
	out := m.current
	out.DNSNames = append([]string(nil), m.current.DNSNames...)
	return out, true
}

// Activate parses, validates, archives, persists, and atomically publishes a
// certificate pair. No new handshake observes the version before it is durable.
func (m *Manager) Activate(certPEM, keyPEM []byte, now time.Time) (Snapshot, error) {
	version, err := Parse(certPEM, keyPEM, now)
	if err != nil {
		return Snapshot{}, err
	}
	if err := m.persist(version); err != nil {
		return Snapshot{}, err
	}
	m.publish(version)
	return version.Copy(), nil
}

// ActivateVersion restores an archived version. It is used by per-node
// rollback after the control plane has selected the node's previous digest.
func (m *Manager) ActivateVersion(versionID string, now time.Time) (Snapshot, error) {
	versionID = normalizeVersionID(versionID)
	if versionID == "" {
		return Snapshot{}, errors.New("certificate version is required")
	}
	version, err := m.loadArchived(versionID, now)
	if err != nil {
		return Snapshot{}, err
	}
	effective := now.UTC()
	version.EffectiveAt = effective
	if err := m.persist(version); err != nil {
		return Snapshot{}, err
	}
	m.publish(version)
	return version.Copy(), nil
}

// TLSConfig returns a config whose GetCertificate always reads the active
// version. The same config remains valid across rotations.
func (m *Manager) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			cert := m.cert.Load()
			if cert == nil {
				return nil, ErrNoActiveVersion
			}
			return cert, nil
		},
	}
}

// Archived returns valid versions available for a targeted rollback.
func (m *Manager) Archived(now time.Time) ([]Snapshot, error) {
	entries, err := os.ReadDir(m.versionsDir())
	if err != nil {
		return nil, fmt.Errorf("read certificate archive: %w", err)
	}
	out := make([]Snapshot, 0, len(entries)/2)
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".crt") {
			continue
		}
		id := strings.TrimSuffix(name, ".crt")
		version, loadErr := m.loadArchived("sha256:"+id, now)
		if loadErr != nil {
			continue
		}
		out = append(out, version.Copy())
	}
	return out, nil
}

func (m *Manager) persist(version *Version) error {
	certPath, keyPath := m.archivePaths(version.ChainDigest)
	if err := writeFileAtomic(certPath, version.CertPEM, 0o644); err != nil {
		return fmt.Errorf("archive certificate: %w", err)
	}
	if err := writeFileAtomic(keyPath, version.KeyPEM, 0o600); err != nil {
		return fmt.Errorf("archive private key: %w", err)
	}
	state, err := json.Marshal(persistedState{
		Version:     version.Version,
		EffectiveAt: version.EffectiveAt.UTC(),
	})
	if err != nil {
		return fmt.Errorf("encode certificate state: %w", err)
	}
	if err := writeFileAtomic(m.statePath(), state, 0o600); err != nil {
		return fmt.Errorf("persist active certificate: %w", err)
	}
	return nil
}

func (m *Manager) publish(version *Version) {
	m.mu.Lock()
	m.current = version.Copy()
	m.cert.Store(&version.Certificate)
	m.mu.Unlock()
}

func (m *Manager) loadArchived(versionID string, now time.Time) (*Version, error) {
	versionID = normalizeVersionID(versionID)
	digest := strings.TrimPrefix(versionID, "sha256:")
	if len(digest) != 64 {
		return nil, fmt.Errorf("invalid certificate version %q", versionID)
	}
	certPath, keyPath := m.archivePaths(digest)
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("read archived certificate: %w", err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("read archived private key: %w", err)
	}
	version, err := Parse(certPEM, keyPEM, now)
	if err != nil {
		return nil, err
	}
	if version.Version != versionID {
		return nil, fmt.Errorf("archived certificate digest mismatch: have %s, want %s", version.Version, versionID)
	}
	return version, nil
}

func (m *Manager) versionsDir() string {
	return filepath.Join(m.dir, "versions")
}

func (m *Manager) statePath() string {
	return filepath.Join(m.dir, "active.json")
}

func (m *Manager) archivePaths(digest string) (string, string) {
	return filepath.Join(m.versionsDir(), digest+".crt"), filepath.Join(m.versionsDir(), digest+".key")
}

func normalizeVersionID(versionID string) string {
	versionID = strings.TrimSpace(versionID)
	if versionID == "" {
		return ""
	}
	if strings.HasPrefix(versionID, "sha256:") {
		return versionID
	}
	if len(versionID) == 64 {
		return "sha256:" + versionID
	}
	return versionID
}

func readState(path string) (persistedState, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return persistedState{}, err
	}
	var state persistedState
	if err := json.Unmarshal(data, &state); err != nil {
		return persistedState{}, fmt.Errorf("decode certificate state: %w", err)
	}
	if state.Version == "" {
		return persistedState{}, errors.New("certificate state has no version")
	}
	return state, nil
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		_ = os.Remove(tmpName)
	}()

	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}
