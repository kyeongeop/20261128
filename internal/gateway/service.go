package gateway

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"local/tlsgateway/internal/config"
	"local/tlsgateway/internal/pki"
	"local/tlsgateway/internal/preview"
	"local/tlsgateway/internal/renewal"
)

type Service struct {
	cfg     *config.Config
	engine  *preview.Engine
	renewer *renewal.Manager

	operationMu sync.Mutex
	certsMu     sync.RWMutex
	certs       []servedCertificate
}

type servedCertificate struct {
	id   string
	cert tls.Certificate
	leaf *x509.Certificate
}

func New(cfg *config.Config) (*Service, error) {
	s := &Service{
		cfg:     cfg,
		engine:  preview.NewEngine(cfg),
		renewer: renewal.NewManager(cfg),
	}
	if err := s.Reload(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Service) Reload() error {
	next := make([]servedCertificate, 0, len(s.cfg.Certificates))
	for i := range s.cfg.Certificates {
		rec := &s.cfg.Certificates[i]
		chain, err := pki.LoadChain(s.cfg.Resolve(rec.CertFile))
		if err != nil {
			return fmt.Errorf("load certificate %q: %w", rec.ID, err)
		}
		key, err := pki.LoadSigner(s.cfg.Resolve(rec.KeyFile))
		if err != nil {
			return fmt.Errorf("load key for %q: %w", rec.ID, err)
		}
		ders := make([][]byte, 0, len(chain.Certs))
		for _, cert := range chain.Certs {
			ders = append(ders, cert.Raw)
		}
		next = append(next, servedCertificate{
			id: rec.ID,
			cert: tls.Certificate{
				Certificate: ders,
				PrivateKey:  key,
				Leaf:        chain.Leaf,
			},
			leaf: chain.Leaf,
		})
	}
	s.certsMu.Lock()
	s.certs = next
	s.certsMu.Unlock()
	return nil
}

func (s *Service) Preview(ctx context.Context, certificateID string) (*preview.Result, error) {
	s.operationMu.Lock()
	defer s.operationMu.Unlock()
	return s.engine.Run(ctx, certificateID)
}

func (s *Service) Renew(ctx context.Context, certificateID string) (*renewal.Result, error) {
	s.operationMu.Lock()
	defer s.operationMu.Unlock()
	result, err := s.renewer.Renew(ctx, certificateID)
	if err != nil {
		return nil, err
	}
	if err := s.Reload(); err != nil {
		return result, fmt.Errorf("renewal wrote files but reload failed: %w", err)
	}
	return result, nil
}

func (s *Service) certificateForHello(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	s.certsMu.RLock()
	defer s.certsMu.RUnlock()
	if len(s.certs) == 0 {
		return nil, fmt.Errorf("no certificates loaded")
	}
	if hello.ServerName != "" {
		for i := range s.certs {
			if s.certs[i].leaf.VerifyHostname(hello.ServerName) == nil {
				return &s.certs[i].cert, nil
			}
		}
	}
	return &s.certs[0].cert, nil
}

func (s *Service) Serve(ctx context.Context) error {
	if err := requireLoopback(s.cfg.AdminListen, "admin_listen"); err != nil {
		return err
	}
	tlsListener, err := net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		return fmt.Errorf("listen TLS gateway: %w", err)
	}
	defer tlsListener.Close()
	adminListener, err := net.Listen("tcp", s.cfg.AdminListen)
	if err != nil {
		return fmt.Errorf("listen admin API: %w", err)
	}
	defer adminListener.Close()

	tlsServer := &http.Server{
		Handler:           s.gatewayHandler(),
		ReadHeaderTimeout: 5 * time.Second,
		TLSConfig: &tls.Config{
			MinVersion:     tls.VersionTLS12,
			MaxVersion:     tls.VersionTLS13,
			NextProtos:     []string{"http/1.1"},
			GetCertificate: s.certificateForHello,
		},
	}
	adminServer := &http.Server{
		Handler:           s.adminHandler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	errs := make(chan error, 2)
	go func() { errs <- tlsServer.Serve(tls.NewListener(tlsListener, tlsServer.TLSConfig)) }()
	go func() { errs <- adminServer.Serve(adminListener) }()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = tlsServer.Shutdown(shutdownCtx)
		_ = adminServer.Shutdown(shutdownCtx)
		return nil
	case err := <-errs:
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = tlsServer.Shutdown(shutdownCtx)
		_ = adminServer.Shutdown(shutdownCtx)
		if err == http.ErrServerClosed {
			return nil
		}
		return err
	}
}

func (s *Service) gatewayHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"service":     "tls-gateway",
			"server_name": r.TLS.ServerName,
			"tls_version": config.TLSVersionName(r.TLS.Version),
			"alpn":        r.TLS.NegotiatedProtocol,
		})
	})
	return mux
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(value)
}
