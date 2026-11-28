package fileshare

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Event 是一条安全审计记录。冻结期间被拒绝的访问也会记录为事件。
type Event struct {
	Time    time.Time `json:"time"`
	Action  string    `json:"action"`
	ActorID string    `json:"actorId"`
	Actor   string    `json:"actor"`
	Path    string    `json:"path,omitempty"`
	Reason  string    `json:"reason,omitempty"`
	Granted bool      `json:"granted"`
}

// AuditLog 将事件以 JSON Lines 追加到文件，同时保留内存副本便于查询。
// 日志文件位于共享目录之外，目录冻结不影响审计写入。
type AuditLog struct {
	mu      sync.Mutex
	file    *os.File
	encoder *json.Encoder
	events  []Event
}

func OpenAuditLog(adminDir string) (*AuditLog, error) {
	if err := os.MkdirAll(adminDir, 0o755); err != nil {
		return nil, err
	}
	path := filepath.Join(adminDir, "audit.log")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	log := &AuditLog{file: f, encoder: json.NewEncoder(f)}
	if err := log.load(path); err != nil {
		f.Close()
		return nil, err
	}
	return log, nil
}

func (l *AuditLog) load(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	for _, line := range splitLines(data) {
		var event Event
		if err := json.Unmarshal(line, &event); err != nil {
			continue
		}
		l.events = append(l.events, event)
	}
	return nil
}

func splitLines(data []byte) [][]byte {
	var lines [][]byte
	start := 0
	for i, b := range data {
		if b == '\n' {
			if i > start {
				lines = append(lines, data[start:i])
			}
			start = i + 1
		}
	}
	if start < len(data) {
		lines = append(lines, data[start:])
	}
	return lines
}

// Record 追加一条审计事件并落盘。落盘失败不影响调用方的访问判定，
// 但事件仍保留在内存中。
func (l *AuditLog) Record(event Event) {
	if event.Time.IsZero() {
		event.Time = time.Now().UTC()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, event)
	_ = l.encoder.Encode(event)
}

// Events 返回审计事件的副本。limit <= 0 表示返回全部。
func (l *AuditLog) Events(limit int) []Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	events := make([]Event, len(l.events))
	copy(events, l.events)
	if limit > 0 && len(events) > limit {
		events = events[len(events)-limit:]
	}
	return events
}

func (l *AuditLog) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.file.Close()
}
