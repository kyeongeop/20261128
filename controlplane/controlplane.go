package controlplane

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

var (
	ErrUnknownRollout = errors.New("rollout not found")
	ErrRolloutActive  = errors.New("an active rollout already exists")
)

// Options configures time-sensitive validation.
type Options struct {
	Now        func() time.Time
	StaleAfter time.Duration
}

// ControlPlane owns the expected node set, latest report per node, and rollout
// history. All exported methods are safe for concurrent HTTP handlers.
type ControlPlane struct {
	mu         sync.RWMutex
	now        func() time.Time
	staleAfter time.Duration
	members    map[string]Member
	reports    map[string]Report
	rollouts   map[string]*Rollout
	activeID   string
}

// New creates a control plane. StaleAfter defaults to 30 seconds.
func New(opts Options) *ControlPlane {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.StaleAfter <= 0 {
		opts.StaleAfter = 30 * time.Second
	}
	return &ControlPlane{
		now:        opts.Now,
		staleAfter: opts.StaleAfter,
		members:    make(map[string]Member),
		reports:    make(map[string]Report),
		rollouts:   make(map[string]*Rollout),
	}
}

// Register adds or updates an expected node. Registering during a rollout adds
// the node to that rollout in a pending state.
func (cp *ControlPlane) Register(member Member) (Member, error) {
	member.ID = strings.TrimSpace(member.ID)
	if member.ID == "" {
		return Member{}, errors.New("node ID is required")
	}
	member.AdminURL = strings.TrimRight(strings.TrimSpace(member.AdminURL), "/")

	cp.mu.Lock()
	defer cp.mu.Unlock()
	now := cp.now().UTC()
	if existing, ok := cp.members[member.ID]; ok {
		member.RegisteredAt = existing.RegisteredAt
		if member.AdminURL == "" {
			member.AdminURL = existing.AdminURL
		}
	} else {
		member.RegisteredAt = now
	}
	cp.members[member.ID] = member
	rollout := cp.activeRolloutLocked()
	if rollout != nil && (rollout.State == RolloutPropagating || rollout.State == RolloutRollingBack) &&
		findRolloutNode(rollout, member.ID) == nil {
		node := RolloutNode{NodeID: member.ID, AdminURL: member.AdminURL, State: NodePropagating}
		switch rollout.State {
		case RolloutPropagating:
			if report, ok := cp.reports[member.ID]; ok {
				node.BeforeVersion = report.Version
				node.ObservedVersion = report.Version
				node.ObservedEffectiveAt = report.EffectiveAt
			}
			node.TargetVersion = rollout.TargetVersion
		case RolloutRollingBack:
			node.State = NodeFailed
			node.Error = "node joined during rollback; no pre-rollout version was recorded"
			rollout.State = RolloutFailed
			finishedAt := now
			rollout.FinishedAt = &finishedAt
		}
		rollout.Nodes = append(rollout.Nodes, node)
		sortRolloutNodes(rollout)
	}
	return member, nil
}

// Report stores the latest node snapshot and advances an active rollout.
func (cp *ControlPlane) Report(report Report) error {
	report.NodeID = strings.TrimSpace(report.NodeID)
	if report.NodeID == "" {
		return errors.New("node ID is required")
	}
	if strings.TrimSpace(report.Version) == "" {
		return errors.New("certificate version is required")
	}

	cp.mu.Lock()
	defer cp.mu.Unlock()
	now := cp.now().UTC()
	if report.ReportedAt.IsZero() {
		report.ReportedAt = now
	} else {
		report.ReportedAt = report.ReportedAt.UTC()
	}
	report.NotBefore = report.NotBefore.UTC()
	report.NotAfter = report.NotAfter.UTC()
	report.EffectiveAt = report.EffectiveAt.UTC()
	report.DNSNames = append([]string(nil), report.DNSNames...)
	cp.reports[report.NodeID] = report

	if _, ok := cp.members[report.NodeID]; !ok {
		cp.members[report.NodeID] = Member{ID: report.NodeID, RegisteredAt: now}
	}
	cp.advanceRolloutLocked(report)
	return nil
}

// Inventory returns a detached, sorted cross-node inventory.
func (cp *ControlPlane) Inventory() Inventory {
	cp.mu.RLock()
	defer cp.mu.RUnlock()
	return cp.inventoryLocked(cp.now().UTC())
}

func (cp *ControlPlane) inventoryLocked(now time.Time) Inventory {
	inv := Inventory{GeneratedAt: now, Nodes: make([]NodeStatus, 0, len(cp.members))}
	ids := make([]string, 0, len(cp.members))
	for id := range cp.members {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	inv.ExpectedNodes = len(ids)

	versions := make(map[string]struct{})
	for _, id := range ids {
		member := cp.members[id]
		status := NodeStatus{NodeID: id, AdminURL: member.AdminURL}
		report, hasReport := cp.reports[id]
		if !hasReport {
			inv.MissingNodeIDs = append(inv.MissingNodeIDs, id)
			status.Issues = append(status.Issues, "no certificate report")
			inv.Nodes = append(inv.Nodes, status)
			continue
		}
		inv.ReportingNodes++
		status.Version = report.Version
		status.LeafDigest = report.LeafDigest
		status.ChainDigest = report.ChainDigest
		status.EffectiveAt = report.EffectiveAt
		status.ReportedAt = report.ReportedAt
		status.NotBefore = report.NotBefore
		status.NotAfter = report.NotAfter
		status.Fresh = cp.freshLocked(report, now)
		status.ValidNow = validAt(report, now)
		if !status.Fresh {
			status.Issues = append(status.Issues, "certificate report is stale")
			inv.Issues = append(inv.Issues, fmt.Sprintf("node %s certificate report is stale", id))
		}
		if !status.ValidNow {
			status.Issues = append(status.Issues, "certificate is not valid now")
			inv.Issues = append(inv.Issues, fmt.Sprintf("node %s certificate is not valid now", id))
		}
		versions[report.Version] = struct{}{}
		inv.Nodes = append(inv.Nodes, status)
	}

	if inv.ExpectedNodes == 0 {
		inv.Issues = append(inv.Issues, "no gateway nodes registered")
	}
	if len(inv.MissingNodeIDs) > 0 {
		inv.Issues = append(inv.Issues, "one or more nodes have not reported")
	}
	if len(versions) == 1 && inv.ReportingNodes == inv.ExpectedNodes {
		for i := range inv.Nodes {
			if inv.Nodes[i].Version != "" {
				inv.Version = inv.Nodes[i].Version
				break
			}
		}
	} else if len(versions) > 1 {
		inv.Issues = append(inv.Issues, "nodes report different certificate versions")
	}

	inv.Consistent = inv.ExpectedNodes > 0 && inv.ReportingNodes == inv.ExpectedNodes &&
		len(versions) == 1 && len(inv.Issues) == 0
	for i := range inv.Nodes {
		node := &inv.Nodes[i]
		node.InSync = inv.Consistent || (inv.Version != "" && node.Version == inv.Version)
		if !inv.Consistent && inv.Version != "" && node.Version != "" && node.Version != inv.Version {
			node.Issues = append(node.Issues, "certificate version differs from cluster")
		}
	}
	return inv
}

func (cp *ControlPlane) freshLocked(report Report, now time.Time) bool {
	if report.ReportedAt.IsZero() {
		return false
	}
	return now.Sub(report.ReportedAt) <= cp.staleAfter
}

func validAt(report Report, now time.Time) bool {
	if report.NotBefore.IsZero() || report.NotAfter.IsZero() {
		return false
	}
	return !now.Before(report.NotBefore) && now.Before(report.NotAfter)
}

func (cp *ControlPlane) NodeReport(nodeID string) (Report, bool) {
	cp.mu.RLock()
	defer cp.mu.RUnlock()
	report, ok := cp.reports[nodeID]
	if ok {
		report.DNSNames = append([]string(nil), report.DNSNames...)
	}
	return report, ok
}

func (cp *ControlPlane) Members() []Member {
	cp.mu.RLock()
	defer cp.mu.RUnlock()
	out := make([]Member, 0, len(cp.members))
	for _, member := range cp.members {
		out = append(out, member)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (cp *ControlPlane) activeRolloutLocked() *Rollout {
	if cp.activeID == "" {
		return nil
	}
	return cp.rollouts[cp.activeID]
}

func findRolloutNode(rollout *Rollout, nodeID string) *RolloutNode {
	for i := range rollout.Nodes {
		if rollout.Nodes[i].NodeID == nodeID {
			return &rollout.Nodes[i]
		}
	}
	return nil
}

func sortRolloutNodes(rollout *Rollout) {
	sort.Slice(rollout.Nodes, func(i, j int) bool {
		return rollout.Nodes[i].NodeID < rollout.Nodes[j].NodeID
	})
}

func (cp *ControlPlane) rolloutViewLocked(rollout *Rollout) Rollout {
	out := *rollout
	out.Nodes = append([]RolloutNode(nil), rollout.Nodes...)
	if out.FullyEffectiveAt != nil {
		t := *out.FullyEffectiveAt
		out.FullyEffectiveAt = &t
	}
	if out.FinishedAt != nil {
		t := *out.FinishedAt
		out.FinishedAt = &t
	}
	return out
}

func validateTarget(version string) (string, error) {
	version = strings.TrimSpace(version)
	if version == "" {
		return "", errors.New("target certificate version is required")
	}
	return version, nil
}
