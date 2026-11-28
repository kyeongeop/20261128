package controlplane

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"time"
)

// Commander applies a selected archived certificate version to one node.
type Commander interface {
	ActivateCertificate(ctx context.Context, member Member, version string) error
}

// BeginRollout captures each node's current version before marking the target
// as propagating. That per-node snapshot is the rollback plan.
func (cp *ControlPlane) BeginRollout(targetVersion string) (Rollout, error) {
	targetVersion, err := validateTarget(targetVersion)
	if err != nil {
		return Rollout{}, err
	}

	cp.mu.Lock()
	defer cp.mu.Unlock()
	if active := cp.activeRolloutLocked(); active != nil &&
		(active.State == RolloutPropagating || active.State == RolloutRollingBack) {
		return Rollout{}, ErrRolloutActive
	}
	if len(cp.members) == 0 {
		return Rollout{}, errors.New("cannot start a rollout without registered nodes")
	}

	ids := make([]string, 0, len(cp.members))
	for id := range cp.members {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	rollout := &Rollout{
		ID:            newRolloutID(),
		TargetVersion: targetVersion,
		State:         RolloutPropagating,
		StartedAt:     cp.now().UTC(),
		Nodes:         make([]RolloutNode, 0, len(ids)),
	}
	for _, id := range ids {
		report, ok := cp.reports[id]
		if !ok {
			return Rollout{}, fmt.Errorf("node %s has no current certificate report", id)
		}
		member := cp.members[id]
		rollout.Nodes = append(rollout.Nodes, RolloutNode{
			NodeID:              id,
			AdminURL:            member.AdminURL,
			BeforeVersion:       report.Version,
			TargetVersion:       targetVersion,
			ObservedVersion:     report.Version,
			ObservedEffectiveAt: report.EffectiveAt,
			State:               NodePropagating,
		})
	}
	cp.rollouts[rollout.ID] = rollout
	cp.activeID = rollout.ID
	cp.advanceRolloutLocked(Report{})
	return cp.rolloutViewLocked(rollout), nil
}

// Rollout returns a detached rollout record. An empty id selects the active
// rollout.
func (cp *ControlPlane) Rollout(id string) (Rollout, error) {
	cp.mu.RLock()
	defer cp.mu.RUnlock()
	rollout := cp.lookupRolloutLocked(id)
	if rollout == nil {
		return Rollout{}, ErrUnknownRollout
	}
	return cp.rolloutViewLocked(rollout), nil
}

// Rollouts returns all rollout records, newest first.
func (cp *ControlPlane) Rollouts() []Rollout {
	cp.mu.RLock()
	defer cp.mu.RUnlock()
	out := make([]Rollout, 0, len(cp.rollouts))
	for _, rollout := range cp.rollouts {
		out = append(out, cp.rolloutViewLocked(rollout))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].StartedAt.After(out[j].StartedAt)
	})
	return out
}

// Rollback sends every node its own pre-rollout version. It never relies on a
// single cluster-wide previous digest.
func (cp *ControlPlane) Rollback(ctx context.Context, rolloutID string, commander Commander) (Rollout, error) {
	cp.mu.Lock()
	rollout := cp.lookupRolloutLocked(rolloutID)
	if rollout == nil {
		cp.mu.Unlock()
		return Rollout{}, ErrUnknownRollout
	}
	if rollout.State == RolloutRolledBack {
		view := cp.rolloutViewLocked(rollout)
		cp.mu.Unlock()
		return view, errors.New("rollout has already been rolled back")
	}

	rollout.State = RolloutRollingBack
	rollout.FullyEffective = false
	rollout.FullyEffectiveAt = nil
	rollout.FinishedAt = nil
	commands := make([]rollbackCommand, 0, len(rollout.Nodes))
	for i := range rollout.Nodes {
		node := &rollout.Nodes[i]
		if node.BeforeVersion == "" {
			node.State = NodeFailed
			node.Error = "no pre-rollout certificate version was recorded"
			continue
		}
		node.TargetVersion = node.BeforeVersion
		node.State = NodeRollbackPending
		node.Error = ""
		member := cp.members[node.NodeID]
		if member.AdminURL == "" {
			member.AdminURL = node.AdminURL
		}
		commands = append(commands, rollbackCommand{nodeID: node.NodeID, member: member, version: node.BeforeVersion})
	}
	cp.mu.Unlock()

	for _, command := range commands {
		if commander == nil {
			continue
		}
		if err := commander.ActivateCertificate(ctx, command.member, command.version); err != nil {
			cp.mu.Lock()
			if node := findRolloutNode(rollout, command.nodeID); node != nil {
				node.State = NodeFailed
				node.Error = err.Error()
			}
			cp.mu.Unlock()
		}
	}

	cp.mu.Lock()
	defer cp.mu.Unlock()
	cp.advanceRolloutLocked(Report{})
	return cp.rolloutViewLocked(rollout), nil
}

type rollbackCommand struct {
	nodeID  string
	member  Member
	version string
}

func (cp *ControlPlane) lookupRolloutLocked(id string) *Rollout {
	if id == "" {
		return cp.activeRolloutLocked()
	}
	return cp.rollouts[id]
}

func (cp *ControlPlane) advanceRolloutLocked(report Report) {
	rollout := cp.activeRolloutLocked()
	if rollout == nil {
		return
	}
	now := cp.now().UTC()

	if report.NodeID != "" && findRolloutNode(rollout, report.NodeID) == nil {
		node := RolloutNode{NodeID: report.NodeID, State: NodePropagating}
		if rollout.State == RolloutRollingBack {
			node.State = NodeFailed
			node.Error = "node joined during rollback; no pre-rollout version was recorded"
			rollout.State = RolloutFailed
			finishedAt := now
			rollout.FinishedAt = &finishedAt
		} else {
			node.TargetVersion = rollout.TargetVersion
		}
		rollout.Nodes = append(rollout.Nodes, node)
	}
	sortRolloutNodes(rollout)

	switch rollout.State {
	case RolloutPropagating, RolloutEffective:
		allTarget := len(rollout.Nodes) > 0
		for i := range rollout.Nodes {
			node := &rollout.Nodes[i]
			current, ok := cp.reports[node.NodeID]
			if !ok {
				node.State = NodePropagating
				allTarget = false
				continue
			}
			node.ObservedVersion = current.Version
			node.ObservedEffectiveAt = current.EffectiveAt
			if current.Version == rollout.TargetVersion && cp.freshLocked(current, now) && validAt(current, now) {
				node.State = NodeEffective
			} else {
				node.State = NodePropagating
				allTarget = false
			}
		}
		inv := cp.inventoryLocked(now)
		if rollout.State == RolloutPropagating && allTarget && inv.Consistent && inv.Version == rollout.TargetVersion {
			rollout.State = RolloutEffective
			rollout.FullyEffective = true
			effectiveAt := now
			rollout.FullyEffectiveAt = &effectiveAt
			finishedAt := now
			rollout.FinishedAt = &finishedAt
		}
	case RolloutRollingBack:
		allRolledBack := len(rollout.Nodes) > 0
		hasFailure := false
		for i := range rollout.Nodes {
			node := &rollout.Nodes[i]
			if node.State == NodeFailed {
				hasFailure = true
				allRolledBack = false
				continue
			}
			current, ok := cp.reports[node.NodeID]
			if !ok {
				node.State = NodeRollbackPending
				allRolledBack = false
				continue
			}
			node.ObservedVersion = current.Version
			node.ObservedEffectiveAt = current.EffectiveAt
			if current.Version == node.TargetVersion && cp.freshLocked(current, now) && validAt(current, now) {
				node.State = NodeRolledBack
			} else {
				node.State = NodeRollbackPending
				allRolledBack = false
			}
		}
		if allRolledBack {
			rollout.State = RolloutRolledBack
			finishedAt := now
			rollout.FinishedAt = &finishedAt
		} else if hasFailure {
			rollout.State = RolloutFailed
			finishedAt := now
			rollout.FinishedAt = &finishedAt
		}
	}
}

func newRolloutID() string {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return fmt.Sprintf("rollout-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(raw[:])
}
