package gateway

import (
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"local-tls-gateway/internal/pki"
	"local-tls-gateway/internal/registration"
)

const maxRequestBody = 1 << 20

// Config contains the dependencies of the local TLS gateway.
type Config struct {
	Authority  *pki.Authority
	Enrollment *registration.Manager
	AdminToken string
	Logger     *slog.Logger
}

// Server exposes enrollment endpoints and an mTLS-protected service route.
type Server struct {
	authority  *pki.Authority
	enrollment *registration.Manager
	adminToken []byte
	logger     *slog.Logger
	handler    http.Handler
}

// New validates the gateway configuration and constructs its routes.
func New(config Config) (*Server, error) {
	if config.Authority == nil {
		return nil, errors.New("certificate authority is required")
	}
	if config.Enrollment == nil {
		return nil, errors.New("enrollment manager is required")
	}
	if config.AdminToken == "" {
		return nil, errors.New("admin token is required")
	}
	if config.Logger == nil {
		config.Logger = slog.Default()
	}

	server := &Server{
		authority:  config.Authority,
		enrollment: config.Enrollment,
		adminToken: []byte(config.AdminToken),
		logger:     config.Logger,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/admin/invitations", server.handleCreateInvitation)
	mux.HandleFunc("POST /v1/registrations/challenge", server.handleCreateChallenge)
	mux.HandleFunc("POST /v1/registrations", server.handleRegister)
	mux.HandleFunc("GET /v1/services/{service}", server.handleService)
	mux.HandleFunc("GET /healthz", server.handleHealth)
	server.handler = mux
	return server, nil
}

// Handler returns the HTTP handler. Registration routes work without a client
// certificate; service routes require a certificate issued for the requested
// service.
func (s *Server) Handler() http.Handler {
	return s.handler
}

// TLSConfig returns a TLS 1.3 configuration that requests and verifies a client
// certificate when one is presented. Requesting rather than requiring a
// certificate keeps registration usable before the client has one.
func (s *Server) TLSConfig(serverCertificate tls.Certificate) *tls.Config {
	clientCAs := x509.NewCertPool()
	clientCAs.AddCert(s.authority.Certificate())
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverCertificate},
		ClientAuth:   tls.VerifyClientCertIfGiven,
		ClientCAs:    clientCAs,
	}
}

// ServeTLS runs the gateway on listener until the HTTP server stops.
func (s *Server) ServeTLS(listener net.Listener, serverCertificate tls.Certificate) error {
	httpServer := &http.Server{
		Handler:           s.Handler(),
		TLSConfig:         s.TLSConfig(serverCertificate),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	return httpServer.ServeTLS(listener, "", "")
}

func (s *Server) isAdminAuthorized(request *http.Request) bool {
	header := request.Header.Get("Authorization")
	const prefix = "Bearer "
	if !strings.HasPrefix(header, prefix) {
		return false
	}
	provided := []byte(strings.TrimPrefix(header, prefix))
	return subtle.ConstantTimeCompare(provided, s.adminToken) == 1
}
