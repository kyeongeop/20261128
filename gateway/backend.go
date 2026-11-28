package gateway

import (
	"bufio"
	"net"
	"sync"
)

// SessionRegistry tracks the live backend sessions owned by each client
// certificate serial. It is intentionally in-memory and keyed by serial, the
// same identifier the gateway revokes on.
type SessionRegistry struct {
	mu       sync.RWMutex
	sessions map[string]map[string]struct{}
}

// NewSessionRegistry builds an empty registry.
func NewSessionRegistry() *SessionRegistry {
	return &SessionRegistry{sessions: make(map[string]map[string]struct{})}
}

// Add registers sessionID for the certificate serial that established it.
func (r *SessionRegistry) Add(serial, sessionID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	set, ok := r.sessions[serial]
	if !ok {
		set = make(map[string]struct{})
		r.sessions[serial] = set
	}
	set[sessionID] = struct{}{}
}

// Remove drops one session.
func (r *SessionRegistry) Remove(serial, sessionID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if set, ok := r.sessions[serial]; ok {
		delete(set, sessionID)
		if len(set) == 0 {
			delete(r.sessions, serial)
		}
	}
}

// Revoke purges every session owned by serial and returns how many were
// removed. Repeated revocation for the same serial is naturally idempotent
// here: once the set is gone, a second purge is a no-op returning zero.
func (r *SessionRegistry) Revoke(serial string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	set, ok := r.sessions[serial]
	if !ok {
		return 0
	}
	count := len(set)
	delete(r.sessions, serial)
	return count
}

// ActiveSessions returns the number of live sessions for serial.
func (r *SessionRegistry) ActiveSessions(serial string) int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.sessions[serial])
}

// Backend is the reference backend: it listens for gateway revocation
// notifications on a plain TCP control endpoint and purges sessions in
// response.
type Backend struct {
	registry *SessionRegistry
	listener net.Listener
	wg       sync.WaitGroup

	// Events receives every parsed notification, mainly for tests/observability.
	Events chan BackendMessage
}

// NewBackend starts a control listener on a local TCP address. Use
// ControlAddress to learn the chosen host:port when binding to port 0.
func NewBackend() (*Backend, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	b := &Backend{
		registry: NewSessionRegistry(),
		listener: listener,
		Events:   make(chan BackendMessage, 32),
	}
	b.wg.Add(1)
	go b.serve()
	return b, nil
}

// Registry exposes the session registry so tests can seed and inspect
// sessions.
func (b *Backend) Registry() *SessionRegistry { return b.registry }

// ControlAddress is the host:port the gateway's notifier should dial.
func (b *Backend) ControlAddress() string { return b.listener.Addr().String() }

func (b *Backend) serve() {
	defer b.wg.Done()
	for {
		conn, err := b.listener.Accept()
		if err != nil {
			return
		}
		b.wg.Add(1)
		go b.handle(conn)
	}
}

func (b *Backend) handle(conn net.Conn) {
	defer b.wg.Done()
	defer conn.Close()
	reader := bufio.NewReader(conn)
	for {
		msg, err := ReadBackendMessage(reader)
		if err != nil {
			// io.EOF, connection reset and malformed payload all end this
			// connection; the listener keeps serving other backends.
			return
		}
		switch msg.Type {
		case "revoke":
			b.registry.Revoke(msg.Serial)
		case "unrevoke":
			// Un-revocation does not restore old sessions (their TLS
			// connections are gone), but it must not purge anything either.
		}
		select {
		case b.Events <- msg:
		default:
		}
	}
}

// Close stops the control listener and waits for in-flight handlers.
func (b *Backend) Close() error {
	err := b.listener.Close()
	b.wg.Wait()
	return err
}
