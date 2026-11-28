package gateway

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"sync"

	"localtls/gateway/internal/config"
	"localtls/gateway/internal/runtime"
)

// Gateway is a local TLS gateway. It serves one tls.Certificate per
// configured virtual host, tracks the fingerprint of every leaf it has
// actually loaded, and supports reloading replaced certificate files
// without restarting the process.
type Gateway struct {
	config   *config.Config
	registry *runtime.Registry

	mu           sync.RWMutex
	certificates map[string]*tls.Certificate
}

// New creates a gateway from configuration and an existing runtime
// registry (pass nil to create one).
func New(cfg *config.Config, registry *runtime.Registry) (*Gateway, error) {
	if registry == nil {
		registry = runtime.NewRegistry()
	}
	g := &Gateway{
		config:       cfg,
		registry:     registry,
		certificates: map[string]*tls.Certificate{},
	}
	if err := g.Load(); err != nil {
		return nil, err
	}
	return g, nil
}

// Registry exposes the runtime fingerprint registry.
func (g *Gateway) Registry() *runtime.Registry {
	return g.registry
}

// Config returns the gateway configuration.
func (g *Gateway) Config() *config.Config {
	return g.config
}

// Load reads every configured certificate pair into memory and records its
// leaf fingerprint in the runtime registry.
func (g *Gateway) Load() error {
	g.mu.Lock()
	defer g.mu.Unlock()

	loaded := make(map[string]*tls.Certificate, len(g.config.Hosts))
	var failures []string
	for _, host := range g.config.Hosts {
		cert, err := tls.LoadX509KeyPair(host.CertFile, host.KeyFile)
		if err != nil {
			failures = append(failures, host.Domain+": "+err.Error())
			continue
		}
		loaded[host.Domain] = &cert
		g.registry.StoreCertificate(host.Domain, &cert)
	}
	if len(failures) > 0 {
		return fmt.Errorf("加载证书失败: %s", joinErrors(failures))
	}
	g.certificates = loaded
	return nil
}

// Reload re-reads certificate files from disk. It is the operation the
// inventory "inconsistent" state says is still pending.
func (g *Gateway) Reload() error {
	return g.Load()
}

// TLSConfig builds the tls.Config used by the listener. GetCertificate
// resolves virtual hosts by SNI so each domain can be reloaded
// independently.
func (g *Gateway) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			g.mu.RLock()
			defer g.mu.RUnlock()
			if cert, ok := g.certificates[hello.ServerName]; ok {
				return cert, nil
			}
			for _, host := range g.config.Hosts {
				if host.Domain == hello.ServerName {
					return nil, errors.New("主机 " + hello.ServerName + " 的证书未加载")
				}
			}
			return nil, errors.New("未知 SNI 主机: " + hello.ServerName)
		},
	}
}

// Listen starts the TLS listener on the configured address.
func (g *Gateway) Listen() (net.Listener, error) {
	listener, err := tls.Listen("tcp", g.config.Listen, g.TLSConfig())
	if err != nil {
		return nil, err
	}
	return listener, nil
}

func joinErrors(messages []string) string {
	joined := ""
	for index, message := range messages {
		if index > 0 {
			joined += "; "
		}
		joined += message
	}
	return joined
}
