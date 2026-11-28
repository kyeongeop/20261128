package router

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

var (
	errNoConfig   = errors.New("sni router: no configuration loaded")
	errUnknownSNI = errors.New("sni router: unrecognized server name")
)

// Config is the on-disk JSON representation of the routing table.
type Config struct {
	// UnknownSNI is "reject" or "default" (default: "default").
	UnknownSNI string       `json:"unknown_sni"`
	Default    CertRef      `json:"default_certificate"`
	Routes     []RouteEntry `json:"routes"`
}

// CertRef points to a PEM certificate chain and its private key.
type CertRef struct {
	CertFile string `json:"cert_file"`
	KeyFile  string `json:"key_file"`
}

// RouteEntry binds a certificate to exact and wildcard domains.
type RouteEntry struct {
	Domains  []string `json:"domains"`
	CertFile string   `json:"cert_file"`
	KeyFile  string   `json:"key_file"`
}

// parseLeaf parses the first certificate in the chain.
func parseLeaf(cert *tls.Certificate) (*x509.Certificate, error) {
	if len(cert.Certificate) == 0 {
		return nil, errors.New("empty certificate chain")
	}
	return x509.ParseCertificate(cert.Certificate[0])
}

// loadCert reads a key pair and attaches the parsed leaf.
func loadCert(certFile, keyFile string) (*tls.Certificate, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	leaf, err := parseLeaf(&cert)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", certFile, err)
	}
	cert.Leaf = leaf
	return &cert, nil
}

// build validates the config and compiles it into an immutable
// snapshot. Relative file paths resolve against baseDir.
func build(cfg *Config, baseDir string) (*snapshot, error) {
	policy := UnknownPolicy(cfg.UnknownSNI)
	if cfg.UnknownSNI == "" {
		policy = PolicyDefault
	}
	if policy != PolicyReject && policy != PolicyDefault {
		return nil, fmt.Errorf("unknown_sni must be %q or %q, got %q",
			PolicyReject, PolicyDefault, cfg.UnknownSNI)
	}

	resolve := func(p string) string {
		if p == "" || filepath.IsAbs(p) {
			return p
		}
		return filepath.Join(baseDir, p)
	}

	defCert, err := loadCert(resolve(cfg.Default.CertFile), resolve(cfg.Default.KeyFile))
	if err != nil {
		return nil, fmt.Errorf("default certificate: %w", err)
	}

	snap := &snapshot{defCert: defCert, policy: policy}
	for i, re := range cfg.Routes {
		if len(re.Domains) == 0 {
			return nil, fmt.Errorf("routes[%d]: no domains", i)
		}
		cert, err := loadCert(resolve(re.CertFile), resolve(re.KeyFile))
		if err != nil {
			return nil, fmt.Errorf("routes[%d]: %w", i, err)
		}
		rt := route{exact: map[string]struct{}{}, cert: cert}
		for _, d := range re.Domains {
			d = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
			if d == "" {
				return nil, fmt.Errorf("routes[%d]: empty domain", i)
			}
			if strings.HasPrefix(d, "*.") {
				rt.wildcards = append(rt.wildcards, d[1:]) // keep ".example.com"
			} else if strings.ContainsAny(d, "*") {
				return nil, fmt.Errorf("routes[%d]: invalid wildcard %q", i, d)
			} else {
				rt.exact[d] = struct{}{}
			}
		}
		snap.routes = append(snap.routes, rt)
	}
	return snap, nil
}

// LoadConfig reads and validates the JSON config at path, then swaps
// it into the router atomically. On any error the previous
// configuration stays active.
func (r *Router) LoadConfig(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read config: %w", err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return fmt.Errorf("parse config %s: %w", path, err)
	}
	snap, err := build(&cfg, filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("build config %s: %w", path, err)
	}
	r.apply(snap)
	r.logger.Debug("sni config reloaded",
		"path", path,
		"routes", len(snap.routes),
		"unknown_policy", snap.policy,
		"default_cert", leafName(snap.defCert),
	)
	return nil
}
