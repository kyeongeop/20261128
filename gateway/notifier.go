package gateway

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"time"
)

// BackendMessage is the envelope pushed to backends when a certificate is
// revoked or un-revoked. One JSON object per line over a plain TCP
// connection keeps the protocol trivial for any backend to parse.
type BackendMessage struct {
	// Type is "revoke" or "unrevoke".
	Type string `json:"type"`
	// Serial is the revoked certificate's serial number in hex.
	Serial string `json:"serial"`
	// Subject is the certificate's distinguished name.
	Subject string `json:"subject"`
	// Purposes are the revoked purposes ("any" means every purpose).
	Purposes []Purpose `json:"purposes"`
	// Reason is the free-form revocation reason supplied by the operator.
	Reason string `json:"reason,omitempty"`
	// At is the UTC revocation timestamp (RFC 3339).
	At time.Time `json:"at"`
}

// Notifier delivers revocation events to a backend so it can drop sessions
// belonging to the revoked certificate.
type Notifier interface {
	Notify(msg BackendMessage) error
}

// TCPNotifier dials a backend's session-control endpoint for each event and
// writes one newline-terminated JSON message. A fresh short-lived dial per
// event means a backend restart is transparent: the next event reconnects.
type TCPNotifier struct {
	// Address is a host:port TCP endpoint.
	Address string
	// DialTimeout bounds the connection attempt; zero means 2 seconds.
	DialTimeout time.Duration
	// WriteTimeout bounds each write; zero means 2 seconds.
	WriteTimeout time.Duration
}

func (n TCPNotifier) timeout() time.Duration {
	if n.DialTimeout > 0 {
		return n.DialTimeout
	}
	return 2 * time.Second
}

// Notify dials the backend, writes the message and closes the connection.
func (n TCPNotifier) Notify(msg BackendMessage) error {
	if n.Address == "" {
		return errors.New("gateway: notifier address is empty")
	}
	conn, err := net.DialTimeout("tcp", n.Address, n.timeout())
	if err != nil {
		return fmt.Errorf("gateway: dial backend %s: %w", n.Address, err)
	}
	defer conn.Close()

	payload, err := json.Marshal(msg)
	if err != nil {
		return fmt.Errorf("gateway: encode revocation message: %w", err)
	}
	payload = append(payload, '\n')

	timeout := n.WriteTimeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	if err := conn.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
		return fmt.Errorf("gateway: set write deadline: %w", err)
	}
	if _, err := conn.Write(payload); err != nil {
		return fmt.Errorf("gateway: send revocation message: %w", err)
	}
	return nil
}

// MultiNotifier fans one event out to several backends. Every backend is
// attempted and the joined errors are returned, so one unreachable backend
// cannot suppress notification of the others.
type MultiNotifier struct {
	Notifiers []Notifier
}

// Notify delivers the message to every configured notifier.
func (m MultiNotifier) Notify(msg BackendMessage) error {
	var errs []error
	for _, n := range m.Notifiers {
		if n == nil {
			continue
		}
		if err := n.Notify(msg); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// ReadBackendMessage decodes one newline-delimited BackendMessage, the
// server-side counterpart of TCPNotifier. It is shared by the reference
// backend and by tests.
func ReadBackendMessage(r *bufio.Reader) (BackendMessage, error) {
	line, err := r.ReadBytes('\n')
	if err != nil {
		return BackendMessage{}, err
	}
	var msg BackendMessage
	if err := json.Unmarshal(line, &msg); err != nil {
		return BackendMessage{}, fmt.Errorf("gateway: decode revocation message: %w", err)
	}
	return msg, nil
}
