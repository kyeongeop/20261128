package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	DefaultListen        = "127.0.0.1:8443"
	DefaultAdminListen   = "127.0.0.1:8080"
	DefaultStateDir      = ".tls-gateway"
	DefaultRenewBefore   = 30 * 24 * time.Hour
	DefaultValidity      = 90 * 24 * time.Hour
	DefaultHandshakeTime = 5 * time.Second
)

type Config struct {
	Listen           string        `json:"listen"`
	AdminListen      string        `json:"admin_listen"`
	StateDir         string        `json:"state_dir"`
	PreviewSeed      string        `json:"preview_seed"`
	HandshakeTimeout string        `json:"handshake_timeout"`
	Certificates     []Certificate `json:"certificates"`
	Clients          []Client      `json:"clients"`

	sourcePath string
	baseDir    string
}

type Certificate struct {
	ID          string   `json:"id"`
	CertFile    string   `json:"cert_file"`
	KeyFile     string   `json:"key_file"`
	RenewBefore string   `json:"renew_before"`
	Validity    string   `json:"validity"`
	ALPN        []string `json:"alpn"`
	Issuer      *Issuer  `json:"issuer,omitempty"`
}

type Issuer struct {
	CertFile  string `json:"cert_file"`
	KeyFile   string `json:"key_file"`
	ChainFile string `json:"chain_file"`
}

type Client struct {
	ID            string   `json:"id"`
	ServerName    string   `json:"server_name"`
	CertificateID string   `json:"certificate_id,omitempty"`
	RootFiles     []string `json:"root_files"`
	MinTLSVersion string   `json:"min_tls_version"`
	MaxTLSVersion string   `json:"max_tls_version"`
	ALPN          []string `json:"alpn"`
	PinnedSPKI    []string `json:"pinned_spki_sha256"`
	TrustPreview  bool     `json:"trust_preview_ca"`
	Optional      bool     `json:"optional"`
}

func Load(path string) (*Config, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}

	var cfg Config
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("decode config: %w", err)
	}
	cfg.sourcePath = absPath
	cfg.baseDir = filepath.Dir(absPath)
	cfg.applyDefaults()
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) applyDefaults() {
	if c.Listen == "" {
		c.Listen = DefaultListen
	}
	if c.AdminListen == "" {
		c.AdminListen = DefaultAdminListen
	}
	if c.StateDir == "" {
		c.StateDir = DefaultStateDir
	}
	if c.PreviewSeed == "" {
		c.PreviewSeed = "tls-gateway-preview-v1"
	}
	if c.HandshakeTimeout == "" {
		c.HandshakeTimeout = DefaultHandshakeTime.String()
	}
	for i := range c.Certificates {
		if c.Certificates[i].RenewBefore == "" {
			c.Certificates[i].RenewBefore = DefaultRenewBefore.String()
		}
		if c.Certificates[i].Validity == "" {
			c.Certificates[i].Validity = DefaultValidity.String()
		}
		for j := range c.Certificates[i].ALPN {
			c.Certificates[i].ALPN[j] = strings.TrimSpace(c.Certificates[i].ALPN[j])
		}
	}
	for i := range c.Clients {
		c.Clients[i].ServerName = strings.TrimSpace(c.Clients[i].ServerName)
	}
}

func (c *Config) validate() error {
	if len(c.Certificates) == 0 {
		return errors.New("config: at least one certificate is required")
	}
	if _, err := time.ParseDuration(c.HandshakeTimeout); err != nil || c.handshakeTimeout() <= 0 {
		return fmt.Errorf("config: invalid handshake_timeout %q", c.HandshakeTimeout)
	}

	ids := make(map[string]struct{}, len(c.Certificates))
	for i := range c.Certificates {
		rec := &c.Certificates[i]
		if rec.ID == "" {
			return fmt.Errorf("config: certificate[%d].id is required", i)
		}
		if !safeID(rec.ID) {
			return fmt.Errorf("config: certificate id %q must contain only letters, digits, '.', '_' or '-'", rec.ID)
		}
		if _, exists := ids[rec.ID]; exists {
			return fmt.Errorf("config: duplicate certificate id %q", rec.ID)
		}
		ids[rec.ID] = struct{}{}
		if rec.CertFile == "" || rec.KeyFile == "" {
			return fmt.Errorf("config: certificate %q needs cert_file and key_file", rec.ID)
		}
		if d, err := time.ParseDuration(rec.RenewBefore); err != nil || d <= 0 {
			return fmt.Errorf("config: certificate %q has invalid renew_before %q", rec.ID, rec.RenewBefore)
		}
		if d, err := time.ParseDuration(rec.Validity); err != nil || d <= 0 {
			return fmt.Errorf("config: certificate %q has invalid validity %q", rec.ID, rec.Validity)
		}
		if rec.Issuer != nil && (rec.Issuer.CertFile == "" || rec.Issuer.KeyFile == "") {
			return fmt.Errorf("config: certificate %q issuer needs cert_file and key_file", rec.ID)
		}
		for _, proto := range rec.ALPN {
			if proto == "" {
				return fmt.Errorf("config: certificate %q has an empty ALPN protocol", rec.ID)
			}
		}
	}

	clientIDs := make(map[string]struct{}, len(c.Clients))
	for i := range c.Clients {
		client := &c.Clients[i]
		if client.ID == "" {
			return fmt.Errorf("config: client[%d].id is required", i)
		}
		if _, exists := clientIDs[client.ID]; exists {
			return fmt.Errorf("config: duplicate client id %q", client.ID)
		}
		clientIDs[client.ID] = struct{}{}
		if client.ServerName == "" && client.CertificateID == "" {
			return fmt.Errorf("config: client %q needs server_name or certificate_id", client.ID)
		}
		if client.CertificateID != "" {
			if _, ok := ids[client.CertificateID]; !ok {
				return fmt.Errorf("config: client %q references unknown certificate %q", client.ID, client.CertificateID)
			}
		}
		minVersion, maxVersion, err := ClientTLSBounds(client)
		if err != nil {
			return fmt.Errorf("config: client %q TLS versions: %w", client.ID, err)
		}
		if maxVersion != 0 && minVersion > maxVersion {
			return fmt.Errorf("config: client %q min_tls_version is newer than max_tls_version", client.ID)
		}
	}
	return nil
}

func safeID(id string) bool {
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			continue
		}
		return false
	}
	return true
}

func (c *Config) Path() string    { return c.sourcePath }
func (c *Config) BaseDir() string { return c.baseDir }
func (c *Config) Resolve(p string) string {
	if p == "" || filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(c.baseDir, p)
}

func (c *Config) StateDirPath() string {
	return c.Resolve(c.StateDir)
}

func (c *Config) handshakeTimeout() time.Duration {
	d, _ := time.ParseDuration(c.HandshakeTimeout)
	return d
}

func (c *Config) HandshakeTimeoutDuration() time.Duration {
	d := c.handshakeTimeout()
	if d <= 0 {
		return DefaultHandshakeTime
	}
	return d
}

func (c *Config) CertificateByID(id string) (*Certificate, error) {
	for i := range c.Certificates {
		if c.Certificates[i].ID == id {
			return &c.Certificates[i], nil
		}
	}
	return nil, fmt.Errorf("certificate %q not found", id)
}

func (r *Certificate) RenewBeforeDuration() time.Duration {
	d, _ := time.ParseDuration(r.RenewBefore)
	return d
}

func (r *Certificate) ValidityDuration() time.Duration {
	d, _ := time.ParseDuration(r.Validity)
	return d
}

func (c *Client) RootPaths(cfg *Config) []string {
	paths := make([]string, 0, len(c.RootFiles))
	for _, p := range c.RootFiles {
		paths = append(paths, cfg.Resolve(p))
	}
	return paths
}

func (c *Client) Required() bool { return !c.Optional }
