package identity

import (
	"errors"
	"testing"
)

func TestSensitiveChangeRequiresAnotherAdmin(t *testing.T) {
	store := loadTestStore(t)
	cs := NewChangeService(store)

	cr, err := cs.Propose("alice", "viewer", []string{"users.read", "roles.read", "users.delete"})
	if err != nil {
		t.Fatalf("Propose: %v", err)
	}
	if cr.Status != StatusPending {
		t.Fatalf("status = %s, want %s", cr.Status, StatusPending)
	}
	if _, err := cs.Apply(cr.ID); !errors.Is(err, ErrBadState) {
		t.Fatalf("apply before approval: %v", err)
	}
	if _, err := cs.Approve(cr.ID, "alice", nil); !errors.Is(err, ErrSelfApproval) {
		t.Fatalf("self approval: %v", err)
	}
	if _, err := cs.Approve(cr.ID, "bob", nil); err != nil {
		t.Fatalf("Approve: %v", err)
	}
	applied, err := cs.Apply(cr.ID)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if applied.Status != StatusApplied {
		t.Fatalf("status = %s", applied.Status)
	}
	role, _ := store.Role("viewer")
	if !contains(role.Actions, "users.delete") {
		t.Fatalf("users.delete not applied: %v", role.Actions)
	}
}

func TestPartialApprovalExcludesSensitiveActions(t *testing.T) {
	store := loadTestStore(t)
	cs := NewChangeService(store)

	// 同时新增敏感动作 users.delete 与非敏感动作 audit.read。
	cr, err := cs.Propose("alice", "viewer", []string{"users.read", "roles.read", "users.delete", "audit.read"})
	if err != nil {
		t.Fatalf("Propose: %v", err)
	}
	// 审批人只批准 audit.read，拒绝 users.delete。
	approved, err := cs.Approve(cr.ID, "bob", []string{"audit.read"})
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	if got := approved.ApprovedAdded; len(got) != 1 || got[0] != "audit.read" {
		t.Fatalf("approved added = %v", got)
	}
	if got := approved.RejectedAdded; len(got) != 1 || got[0] != "users.delete" {
		t.Fatalf("rejected added = %v", got)
	}
	if _, err := cs.Apply(cr.ID); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	role, _ := store.Role("viewer")
	if contains(role.Actions, "users.delete") {
		t.Fatalf("rejected sensitive action applied: %v", role.Actions)
	}
	if !contains(role.Actions, "audit.read") {
		t.Fatalf("approved action missing: %v", role.Actions)
	}
}

func TestNonSensitiveChangeAppliesWithoutApproval(t *testing.T) {
	store := loadTestStore(t)
	cs := NewChangeService(store)

	cr, err := cs.Propose("alice", "viewer", []string{"users.read", "roles.read", "audit.read"})
	if err != nil {
		t.Fatalf("Propose: %v", err)
	}
	if cr.Status != StatusReady {
		t.Fatalf("status = %s, want %s", cr.Status, StatusReady)
	}
	if _, err := cs.Apply(cr.ID); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	role, _ := store.Role("viewer")
	if !contains(role.Actions, "audit.read") {
		t.Fatalf("change not applied: %v", role.Actions)
	}
}

func TestApproveValidatesActionsInDiff(t *testing.T) {
	store := loadTestStore(t)
	cs := NewChangeService(store)
	cr, err := cs.Propose("alice", "viewer", []string{"users.read", "users.delete"})
	if err != nil {
		t.Fatalf("Propose: %v", err)
	}
	if _, err := cs.Approve(cr.ID, "bob", []string{"billing.manage"}); err == nil {
		t.Fatal("expected error approving action outside the diff")
	}
}

func TestApprovalHashBindsContent(t *testing.T) {
	store := loadTestStore(t)
	cs := NewChangeService(store)
	cr, err := cs.Propose("alice", "viewer", []string{"users.read", "users.delete"})
	if err != nil {
		t.Fatalf("Propose: %v", err)
	}
	if _, err := cs.Approve(cr.ID, "bob", nil); err != nil {
		t.Fatalf("Approve: %v", err)
	}
	// 篡改审批哈希后应用必须失败。
	stale := cs.changes[cr.ID]
	stale.Hash = hashChange("viewer", []string{"users.read", "users.delete", "audit.export"})
	if _, err := cs.Apply(cr.ID); !errors.Is(err, ErrStaleHash) {
		t.Fatalf("expected ErrStaleHash, got %v", err)
	}
}

func contains(list []string, v string) bool {
	for _, item := range list {
		if item == v {
			return true
		}
	}
	return false
}
