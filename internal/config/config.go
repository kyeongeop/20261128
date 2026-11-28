package config

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// Host is one TLS virtual host served by the gateway.
type Host struct {
	// Domain is the SNI/Host name clients use for this virtual host.
	Domain string `json:"domain"`
	// CertFile is the PEM bundle (leaf + chain) configured for the host.
	CertFile string `json:"certFile"`
	// KeyFile is the matching private key. When empty the scanner infers a
	// key file next to the certificate bundle.
	KeyFile string `json:"keyFile,omitempty"`
}

// Config is the gateway's static TLS configuration.
type Config struct {
	// Listen is the TLS listen address, for example ":8443".
	Listen string `json:"listen"`
	// BaseDir anchors relative CertRoots/CertFile/KeyFile paths. When empty
	// the process working directory is used. The loader sets it to the
	// config file's directory when the JSON does not specify it.
	BaseDir string `json:"baseDir,omitempty"`
	// CertRoots lists directories that may contain gateway certificates.
	// Inventory scans walk every root recursively.
	CertRoots []string `json:"certRoots"`
	// Hosts binds domain names to certificate files.
	Hosts []Host `json:"hosts"`
}

// Load reads and validates a JSON gateway configuration. Relative paths are
// resolved against the directory holding the config file.
func Load(path string) (*Config, error) {
	bytes, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := json.Unmarshal(bytes, &cfg); err != nil {
		return nil, err
	}
	baseDir := filepath.Dir(path)
	if cfg.BaseDir != "" {
		baseDir = cfg.BaseDir
	}
	cfg.resolvePaths(baseDir)
	return &cfg, nil
}

func (c *Config) resolvePaths(baseDir string) {
	if !filepath.IsAbs(baseDir) {
		abs, err := filepath.Abs(baseDir)
		if err == nil {
			baseDir = abs
		}
	}
	c.BaseDir = baseDir
	for index := range c.CertRoots {
		c.CertRoots[index] = resolve(baseDir, c.CertRoots[index])
	}
	for index := range c.Hosts {
		c.Hosts[index].CertFile = resolve(baseDir, c.Hosts[index].CertFile)
		if c.Hosts[index].KeyFile != "" {
			c.Hosts[index].KeyFile = resolve(baseDir, c.Hosts[index].KeyFile)
		}
	}
}

func resolve(baseDir, path string) string {
	if filepath.IsAbs(path) {
		return filepath.Clean(path)
	}
	return filepath.Clean(filepath.Join(baseDir, path))
}

// Bindings maps an absolute certificate file path to the domains whose
// configuration references it.
func (c *Config) Bindings() map[string][]string {
	bindings := make(map[string][]string, len(c.Hosts))
	for _, host := range c.Hosts {
		bindings[host.CertFile] = append(bindings[host.CertFile], host.Domain)
	}
	return bindings
}

// HostByDomain returns the virtual host configuration for a domain.
func (c *Config) HostByDomain(domain string) (Host, bool) {
	for _, host := range c.Hosts {
		if host.Domain == domain {
			return host, true
		}
	}
	return Host{}, false
}
