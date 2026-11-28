package session

import "sync"

// Connection represents one live connection bound to a session.
type Connection struct {
	ID        string
	SessionID string
	done      chan struct{}
}

// Done closes when the connection has been terminated server-side.
func (c *Connection) Done() <-chan struct{} { return c.done }

// ConnectionRegistry tracks active connections per session so that bulk
// termination can drop them immediately.
type ConnectionRegistry struct {
	mu    sync.Mutex
	conns map[string]map[string]*Connection // sessionID -> connID -> conn
}

func NewConnectionRegistry() *ConnectionRegistry {
	return &ConnectionRegistry{conns: map[string]map[string]*Connection{}}
}

// Register attaches a new connection to a session.
func (r *ConnectionRegistry) Register(sessionID, connID string) *Connection {
	r.mu.Lock()
	defer r.mu.Unlock()
	conn := &Connection{ID: connID, SessionID: sessionID, done: make(chan struct{})}
	if r.conns[sessionID] == nil {
		r.conns[sessionID] = map[string]*Connection{}
	}
	r.conns[sessionID][connID] = conn
	return conn
}

// Unregister removes a connection (client disconnect or server close).
func (r *ConnectionRegistry) Unregister(conn *Connection) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if conns, ok := r.conns[conn.SessionID]; ok {
		delete(conns, conn.ID)
		if len(conns) == 0 {
			delete(r.conns, conn.SessionID)
		}
	}
}

// CloseSession force-closes every active connection of the session and
// returns how many were closed.
func (r *ConnectionRegistry) CloseSession(sessionID string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	conns := r.conns[sessionID]
	delete(r.conns, sessionID)
	for _, conn := range conns {
		close(conn.done)
	}
	return len(conns)
}

// Count reports how many connections a session currently holds.
func (r *ConnectionRegistry) Count(sessionID string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.conns[sessionID])
}
