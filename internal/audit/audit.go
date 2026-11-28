// Package audit appends immutable JSON audit records to a file inside the
// repository data directory. Both successful and denied token usage are
// recorded; denial records never echo details of namespaces other than the
// one carried by the request itself.
package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Outcome values.
const (
	OutcomeSuccess = "success"
	OutcomeFailure = "failure"
)

// Event is one audit record.
type Event struct {
	Time       string `json:"time"`
	TokenID    string `json:"token_id,omitempty"`
	Purpose    string `json:"purpose,omitempty"`
	Action     string `json:"action,omitempty"`
	Namespace  string `json:"namespace,omitempty"`
	Name       string `json:"name,omitempty"`
	Version    string `json:"version,omitempty"`
	Method     string `json:"method,omitempty"`
	Path       string `json:"path,omitempty"`
	RemoteAddr string `json:"remote_addr,omitempty"`
	Outcome    string `json:"outcome"`
	Reason     string `json:"reason,omitempty"`
	StatusCode int    `json:"status_code"`
}

// Logger serializes concurrent appends inside one process; flock in the
// caller serializes across processes for metadata mutations.
type Logger struct {
	path string
	mu   sync.Mutex
}

// New creates the audit directory if needed.
func New(dataDir string) (*Logger, error) {
	dir := filepath.Join(dataDir, "audit")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Logger{path: filepath.Join(dir, "audit.log")}, nil
}

// Append writes one JSON line.
func (l *Logger) Append(event Event) error {
	if event.Time == "" {
		event.Time = time.Now().UTC().Format(time.RFC3339Nano)
	}
	line, err := json.Marshal(event)
	if err != nil {
		return err
	}
	line = append(line, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()

	file, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer file.Close()
	_, err = file.Write(line)
	return err
}

// ReadAll returns every recorded event, oldest first.
func (l *Logger) ReadAll() ([]Event, error) {
	l.mu.Lock()
	data, err := os.ReadFile(l.path)
	l.mu.Unlock()
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var events []Event
	start := 0
	for i := 0; i < len(data); i++ {
		if data[i] != '\n' {
			continue
		}
		var event Event
		if err := json.Unmarshal(data[start:i], &event); err != nil {
			return nil, err
		}
		events = append(events, event)
		start = i + 1
	}
	return events, nil
}
