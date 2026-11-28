// Package tlsgateway exposes a local HTTPS listener backed by a reloadable
// certificate manager.
package tlsgateway

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/kyeongeop/20261128/certver"
)

// Server is a local TLS HTTP gateway. Certificate rotation does not replace the
// listener: crypto/tls asks the manager for the active certificate on each
// handshake.
type Server struct {
	manager  *certver.Manager
	handler  http.Handler
	http     *http.Server
	mu       sync.Mutex
	listener net.Listener
	address  string
	serveErr chan error
}

// New creates a gateway without opening a listener.
func New(manager *certver.Manager, handler http.Handler) (*Server, error) {
	if manager == nil {
		return nil, errors.New("certificate manager is required")
	}
	if handler == nil {
		handler = http.NewServeMux()
	}
	return &Server{manager: manager, handler: handler, serveErr: make(chan error, 1)}, nil
}

// Start listens on addr. Use ":0" or "127.0.0.1:0" to allocate a local port.
func (s *Server) Start(addr string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener != nil {
		return errors.New("gateway is already started")
	}

	raw, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", addr, err)
	}
	tlsListener := tls.NewListener(raw, s.manager.TLSConfig())
	s.listener = tlsListener
	s.address = raw.Addr().String()
	s.http = &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       30 * time.Second,
		ErrorLog:          slog.NewLogLogger(slog.Default().Handler(), slog.LevelWarn),
	}
	go func() {
		err := s.http.Serve(tlsListener)
		if err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			s.serveErr <- err
		}
		close(s.serveErr)
	}()
	return nil
}

// Address reports the bound address after Start.
func (s *Server) Address() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.address
}

// Errors reports a terminal serve error, if any.
func (s *Server) Errors() <-chan error {
	return s.serveErr
}

// Shutdown gracefully stops the listener and active requests.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	httpServer := s.http
	s.mu.Unlock()
	if httpServer == nil {
		return nil
	}
	return httpServer.Shutdown(ctx)
}

// Handler returns the small status API served over TLS. The certificate digest
// is read at request time, so it always describes the version used by the
// current listener.
func Handler(manager *certver.Manager) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /certificate", func(w http.ResponseWriter, _ *http.Request) {
		snapshot, ok := manager.Active()
		if !ok {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": certver.ErrNoActiveVersion.Error()})
			return
		}
		writeJSON(w, http.StatusOK, snapshot)
	})
	return mux
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
