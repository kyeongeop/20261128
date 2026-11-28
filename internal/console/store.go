package console

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

func loadState(path string) (State, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return State{Version: stateVersion}, nil
	}
	if err != nil {
		return State{}, fmt.Errorf("read identity data: %w", err)
	}

	var state State
	if err := json.Unmarshal(data, &state); err != nil {
		return State{}, fmt.Errorf("decode identity data: %w", err)
	}
	if state.Version == 0 {
		state.Version = stateVersion
	}
	if state.Version != stateVersion {
		return State{}, fmt.Errorf("unsupported identity data version %d", state.Version)
	}
	normalizeState(&state)
	return state, nil
}

func saveState(path string, state State) error {
	state.Version = stateVersion
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("encode identity data: %w", err)
	}
	data = append(data, '\n')

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create identity data directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".identity-*.json")
	if err != nil {
		return fmt.Errorf("create temporary identity data: %w", err)
	}
	tmpName := tmp.Name()
	defer func() {
		_ = os.Remove(tmpName)
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("secure temporary identity data: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write identity data: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync identity data: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close identity data: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("replace identity data: %w", err)
	}
	return nil
}

func normalizeState(state *State) {
	if state.Users == nil {
		state.Users = []User{}
	}
	if state.Devices == nil {
		state.Devices = []Device{}
	}
	if state.Sessions == nil {
		state.Sessions = []Session{}
	}
	if state.PushCredentials == nil {
		state.PushCredentials = []PushCredential{}
	}
	for i := range state.Devices {
		if state.Devices[i].RiskFlags == nil {
			state.Devices[i].RiskFlags = []string{}
		}
	}
}

func cloneState(in State) State {
	out := State{
		Version:         in.Version,
		Users:           append([]User(nil), in.Users...),
		Devices:         make([]Device, len(in.Devices)),
		Sessions:        make([]Session, len(in.Sessions)),
		PushCredentials: make([]PushCredential, len(in.PushCredentials)),
	}
	for i := range in.Devices {
		out.Devices[i] = cloneDevice(in.Devices[i])
	}
	for i := range in.Sessions {
		out.Sessions[i] = in.Sessions[i]
		out.Sessions[i].RevokedAt = cloneTime(in.Sessions[i].RevokedAt)
	}
	for i := range in.PushCredentials {
		out.PushCredentials[i] = in.PushCredentials[i]
		out.PushCredentials[i].RevokedAt = cloneTime(in.PushCredentials[i].RevokedAt)
	}
	return out
}

func cloneDevice(in Device) Device {
	out := in
	out.LastVerifiedAt = cloneTime(in.LastVerifiedAt)
	out.RevokedAt = cloneTime(in.RevokedAt)
	out.RiskFlags = append([]string(nil), in.RiskFlags...)
	out.Certificate.NotBefore = cloneTime(in.Certificate.NotBefore)
	out.Certificate.NotAfter = cloneTime(in.Certificate.NotAfter)
	return out
}

func cloneTime(in *time.Time) *time.Time {
	if in == nil {
		return nil
	}
	v := *in
	return &v
}
