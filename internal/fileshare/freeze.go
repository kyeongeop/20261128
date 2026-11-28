package fileshare

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var (
	ErrAlreadyFrozen   = errors.New("directory is already frozen")
	ErrNotFrozen       = errors.New("directory is not frozen")
	ErrReasonRequired  = errors.New("unfreeze reason is required")
	ErrConfirmRequired = errors.New("admin confirmation is required to unfreeze")
)

const stateFileName = "freeze_state.json"

// FreezeInfo 描述一次冻结/解冻动作。
type FreezeInfo struct {
	At       time.Time `json:"at"`
	ActorID  string    `json:"actorId,omitempty"`
	Reason   string    `json:"reason,omitempty"`
	Duration string    `json:"duration,omitempty"`
}

// freezeState 持久化到共享目录之外，进程重启后冻结仍然生效。
type freezeState struct {
	Frozen       bool        `json:"frozen"`
	FrozenAt     time.Time   `json:"frozenAt,omitempty"`
	FrozenBy     string      `json:"frozenBy,omitempty"`
	FreezeReason string      `json:"freezeReason,omitempty"`
	LastUnfreeze *FreezeInfo `json:"lastUnfreeze,omitempty"`
}

// FreezeStatus 是面向 API 的只读快照。
type FreezeStatus struct {
	Frozen       bool        `json:"frozen"`
	FrozenAt     time.Time   `json:"frozenAt,omitempty"`
	FrozenBy     string      `json:"frozenBy,omitempty"`
	FreezeReason string      `json:"freezeReason,omitempty"`
	LastUnfreeze *FreezeInfo `json:"lastUnfreeze,omitempty"`
}

// FreezeManager 管理目录紧急冻结状态，冻结只切换标记，不删除或移动任何数据。
type FreezeManager struct {
	mu    sync.RWMutex
	state freezeState
	path  string
}

func LoadFreezeManager(adminDir string) (*FreezeManager, error) {
	if err := os.MkdirAll(adminDir, 0o755); err != nil {
		return nil, err
	}
	manager := &FreezeManager{path: filepath.Join(adminDir, stateFileName)}
	data, err := os.ReadFile(manager.path)
	if errors.Is(err, os.ErrNotExist) {
		return manager, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &manager.state); err != nil {
		return nil, err
	}
	return manager, nil
}

// Freeze 立即冻结目录。重复冻结返回 ErrAlreadyFrozen。
func (m *FreezeManager) Freeze(actorID, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state.Frozen {
		return ErrAlreadyFrozen
	}
	m.state.Frozen = true
	m.state.FrozenAt = time.Now().UTC()
	m.state.FrozenBy = actorID
	m.state.FreezeReason = strings.TrimSpace(reason)
	return m.persistLocked()
}

// Unfreeze 解冻目录，必须提供原因并显式确认。
func (m *FreezeManager) Unfreeze(actorID, reason string, confirmed bool) error {
	if strings.TrimSpace(reason) == "" {
		return ErrReasonRequired
	}
	if !confirmed {
		return ErrConfirmRequired
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.state.Frozen {
		return ErrNotFrozen
	}
	info := &FreezeInfo{
		At:      time.Now().UTC(),
		ActorID: actorID,
		Reason:  strings.TrimSpace(reason),
	}
	if !m.state.FrozenAt.IsZero() {
		info.Duration = info.At.Sub(m.state.FrozenAt).String()
	}
	m.state.Frozen = false
	m.state.FrozenAt = time.Time{}
	m.state.FrozenBy = ""
	m.state.FreezeReason = ""
	m.state.LastUnfreeze = info
	return m.persistLocked()
}

func (m *FreezeManager) IsFrozen() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.state.Frozen
}

func (m *FreezeManager) Status() FreezeStatus {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return FreezeStatus{
		Frozen:       m.state.Frozen,
		FrozenAt:     m.state.FrozenAt,
		FrozenBy:     m.state.FrozenBy,
		FreezeReason: m.state.FreezeReason,
		LastUnfreeze: m.state.LastUnfreeze,
	}
}

// persistLocked 原子写入状态文件（临时文件 + rename），调用方需持有写锁。
func (m *FreezeManager) persistLocked() error {
	data, err := json.MarshalIndent(m.state, "", "  ")
	if err != nil {
		return err
	}
	tmp := m.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.path)
}
