package controlplane_test

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/kyeongeop/20261128/controlplane"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Add(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func newTestCP(clock *fakeClock, staleAfter time.Duration) *controlplane.ControlPlane {
	return controlplane.New(controlplane.Options{Now: clock.Now, StaleAfter: staleAfter})
}

func register(t *testing.T, cp *controlplane.ControlPlane, ids ...string) {
	t.Helper()
	for _, id := range ids {
		if _, err := cp.Register(controlplane.Member{ID: id}); err != nil {
			t.Fatal(err)
		}
	}
}

func report(t *testing.T, cp *controlplane.ControlPlane, id, version string, at time.Time) {
	t.Helper()
	err := cp.Report(controlplane.Report{
		NodeID:      id,
		Version:     version,
		LeafDigest:  "leaf-" + version,
		ChainDigest: "chain-" + version,
		NotBefore:   at.Add(-time.Hour),
		NotAfter:    at.Add(time.Hour),
		EffectiveAt: at,
		ReportedAt:  at,
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestRolloutWaitsForEveryNode(t *testing.T) {
	clock := &fakeClock{now: time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)}
	cp := newTestCP(clock, time.Minute)
	register(t, cp, "node-a", "node-b", "node-c")
	for _, id := range []string{"node-a", "node-b", "node-c"} {
		report(t, cp, id, "v1", clock.Now())
	}
	initial := cp.Inventory()
	if !initial.Consistent || initial.Version != "v1" || len(initial.Nodes) != 3 {
		t.Fatalf("unexpected initial inventory: %+v", initial)
	}

	rollout, err := cp.BeginRollout("v2")
	if err != nil {
		t.Fatal(err)
	}
	if rollout.State != controlplane.RolloutPropagating || rollout.FullyEffective {
		t.Fatalf("new rollout prematurely effective: %+v", rollout)
	}

	clock.Add(time.Second)
	report(t, cp, "node-a", "v2", clock.Now())
	clock.Add(time.Second)
	report(t, cp, "node-b", "v2", clock.Now())
	partial, err := cp.Rollout(rollout.ID)
	if err != nil {
		t.Fatal(err)
	}
	if partial.FullyEffective || partial.State != controlplane.RolloutPropagating {
		t.Fatalf("partial rollout became effective: %+v", partial)
	}

	clock.Add(time.Second)
	report(t, cp, "node-c", "v2", clock.Now())
	complete, err := cp.Rollout(rollout.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !complete.FullyEffective || complete.State != controlplane.RolloutEffective || complete.FullyEffectiveAt == nil {
		t.Fatalf("complete rollout was not marked effective: %+v", complete)
	}
	for _, node := range complete.Nodes {
		if node.State != controlplane.NodeEffective || node.ObservedVersion != "v2" {
			t.Fatalf("node not effective: %+v", node)
		}
	}
}

func TestStaleNodeBlocksFullEffectiveness(t *testing.T) {
	clock := &fakeClock{now: time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)}
	cp := newTestCP(clock, time.Minute)
	register(t, cp, "node-a", "node-b")
	report(t, cp, "node-a", "v1", clock.Now())
	report(t, cp, "node-b", "v1", clock.Now())
	rollout, err := cp.BeginRollout("v2")
	if err != nil {
		t.Fatal(err)
	}

	report(t, cp, "node-a", "v2", clock.Now())
	clock.Add(2 * time.Minute)
	report(t, cp, "node-b", "v2", clock.Now())
	partial, err := cp.Rollout(rollout.ID)
	if err != nil {
		t.Fatal(err)
	}
	if partial.FullyEffective {
		t.Fatal("rollout became effective while one node report was stale")
	}
	if cp.Inventory().Consistent {
		t.Fatal("inventory marked a stale node as consistent")
	}

	clock.Add(time.Second)
	report(t, cp, "node-a", "v2", clock.Now())
	complete, err := cp.Rollout(rollout.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !complete.FullyEffective {
		t.Fatalf("rollout did not complete after heartbeat: %+v", complete)
	}
}

func TestInventoryReportsMissingAndMismatchedNodes(t *testing.T) {
	clock := &fakeClock{now: time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)}
	cp := newTestCP(clock, time.Minute)
	register(t, cp, "node-a", "node-b", "node-c")
	report(t, cp, "node-a", "v1", clock.Now())
	report(t, cp, "node-b", "v2", clock.Now())

	inv := cp.Inventory()
	if inv.Consistent || inv.ReportingNodes != 2 || inv.ExpectedNodes != 3 {
		t.Fatalf("unexpected inventory counts: %+v", inv)
	}
	if len(inv.MissingNodeIDs) != 1 || inv.MissingNodeIDs[0] != "node-c" {
		t.Fatalf("missing nodes=%v", inv.MissingNodeIDs)
	}
	for _, node := range inv.Nodes {
		if node.EffectiveAt != clock.Now() && node.NodeID != "node-c" {
			t.Fatalf("node %s effective time=%s", node.NodeID, node.EffectiveAt)
		}
	}
	if len(inv.Issues) < 2 {
		t.Fatalf("expected mismatch and missing issues, got %v", inv.Issues)
	}
}

type recordingCommander struct {
	cp     *controlplane.ControlPlane
	clock  *fakeClock
	mu     sync.Mutex
	called map[string]string
}

func (c *recordingCommander) ActivateCertificate(_ context.Context, member controlplane.Member, version string) error {
	c.mu.Lock()
	c.called[member.ID] = version
	c.mu.Unlock()
	now := c.clock.Now().Add(time.Second)
	return c.cp.Report(controlplane.Report{
		NodeID:      member.ID,
		Version:     version,
		LeafDigest:  "leaf-" + version,
		ChainDigest: "chain-" + version,
		NotBefore:   now.Add(-time.Hour),
		NotAfter:    now.Add(time.Hour),
		EffectiveAt: now,
		ReportedAt:  now,
	})
}

func TestRollbackUsesEachNodesPreviousVersion(t *testing.T) {
	clock := &fakeClock{now: time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)}
	cp := newTestCP(clock, time.Minute)
	register(t, cp, "node-a", "node-b")
	report(t, cp, "node-a", "v1-a", clock.Now())
	report(t, cp, "node-b", "v1-b", clock.Now())

	rollout, err := cp.BeginRollout("v2")
	if err != nil {
		t.Fatal(err)
	}
	report(t, cp, "node-a", "v2", clock.Now())
	report(t, cp, "node-b", "v2", clock.Now())
	if current, _ := cp.Rollout(rollout.ID); !current.FullyEffective {
		t.Fatal("test setup did not reach full propagation")
	}

	commander := &recordingCommander{cp: cp, clock: clock, called: make(map[string]string)}
	rolledBack, err := cp.Rollback(context.Background(), rollout.ID, commander)
	if err != nil {
		t.Fatal(err)
	}
	if commander.called["node-a"] != "v1-a" || commander.called["node-b"] != "v1-b" {
		t.Fatalf("rollback commands=%v", commander.called)
	}
	if rolledBack.State != controlplane.RolloutRolledBack || rolledBack.FullyEffective {
		t.Fatalf("unexpected rollback state: %+v", rolledBack)
	}
	for _, node := range rolledBack.Nodes {
		want := fmt.Sprintf("v1-%s", node.NodeID[len(node.NodeID)-1:])
		if node.BeforeVersion != want || node.TargetVersion != want || node.ObservedVersion != want {
			t.Fatalf("node rollback not pinned: %+v", node)
		}
		if node.State != controlplane.NodeRolledBack {
			t.Fatalf("node state=%s, want rolled_back", node.State)
		}
	}
}

func TestNodeJoiningDuringRollbackIsLocatedAndFlagged(t *testing.T) {
	clock := &fakeClock{now: time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)}
	cp := newTestCP(clock, time.Minute)
	register(t, cp, "node-a")
	report(t, cp, "node-a", "v1", clock.Now())
	rollout, err := cp.BeginRollout("v2")
	if err != nil {
		t.Fatal(err)
	}
	report(t, cp, "node-a", "v2", clock.Now())
	if _, err := cp.Rollback(context.Background(), rollout.ID, nil); err != nil {
		t.Fatal(err)
	}

	if _, err := cp.Register(controlplane.Member{ID: "node-b"}); err != nil {
		t.Fatal(err)
	}
	current, err := cp.Rollout(rollout.ID)
	if err != nil {
		t.Fatal(err)
	}
	if current.State != controlplane.RolloutFailed || len(current.Nodes) != 2 {
		t.Fatalf("unexpected rollout after late join: %+v", current)
	}
	late := current.Nodes[1]
	if late.NodeID != "node-b" || late.State != controlplane.NodeFailed || late.Error == "" {
		t.Fatalf("late node was not located: %+v", late)
	}
}
