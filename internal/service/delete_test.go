package service

import (
	"errors"
	"testing"
	"time"

	"pkgrepo/internal/store"
)

func TestConfirmBeforeExpiryFails(t *testing.T) {
	svc, clk := newTestService(t, 48*time.Hour)
	uploadPkg(t, svc, "lib", "2.0", "alice")
	req, _, err := svc.RequestDeletion("lib", "2.0", "alice")
	if err != nil {
		t.Fatal(err)
	}
	clk.advance(47 * time.Hour)
	if _, _, err := svc.Confirm(req.ID, "carol"); !errors.Is(err, ErrTooSoon) {
		t.Fatalf("want ErrTooSoon, got %v", err)
	}
	// Stage must still be pending and request stays revocable.
	if got, _, err := svc.GetRequest(req.ID); err != nil || got.Stage != store.StagePending {
		t.Fatalf("stage = %s, err = %v", got.Stage, err)
	}
}

func TestReferencedPackageCannotCompleteDeletion(t *testing.T) {
	svc, clk := newTestService(t, time.Hour)
	uploadPkg(t, svc, "lib", "3.0", "alice")

	build, err := svc.RegisterBuild("pipeline-1", []store.PackageRef{
		{Name: "lib", Version: "3.0"},
	})
	if err != nil {
		t.Fatal(err)
	}

	req, impact, err := svc.RequestDeletion("lib", "3.0", "alice")
	if err != nil {
		t.Fatal(err)
	}
	if len(impact.Builds) != 1 || len(impact.ReferencedBy) != 1 {
		t.Fatalf("impact should list the running build: %+v", impact)
	}

	clk.advance(2 * time.Hour)
	_, _, err = svc.Confirm(req.ID, "carol")
	var referenced *ErrReferenced
	if !errors.As(err, &referenced) {
		t.Fatalf("want *ErrReferenced, got %v", err)
	}

	// Request remains expired/confirmable later; package is still pending.
	got, err := svc.GetPackage("lib", "3.0")
	if err != nil || got.Status != store.StatusPending {
		t.Fatalf("package = %+v, err = %v", got, err)
	}

	// Once the build finishes, the package is no longer referenced.
	if _, err := svc.FinishBuild(build.ID, "succeeded"); err != nil {
		t.Fatal(err)
	}
	req2, impact2, err := svc.GetRequest(req.ID)
	if err != nil {
		t.Fatal(err)
	}
	if req2.Stage != store.StageExpired || len(impact2.ReferencedBy) != 0 {
		t.Fatalf("want expired with no blockers, got %+v %+v", req2, impact2)
	}
	if _, _, err := svc.Confirm(req.ID, "carol"); err != nil {
		t.Fatalf("confirm after build finish: %v", err)
	}
	got, _ = svc.GetPackage("lib", "3.0")
	if got != nil {
		t.Fatalf("package should be gone, got %+v", got)
	}
}

func TestWithdrawOnlyDuringWindowAndByAuthorizedActor(t *testing.T) {
	svc, clk := newTestService(t, time.Hour)
	uploadPkg(t, svc, "lib", "4.0", "alice")
	req, _, err := svc.RequestDeletion("lib", "4.0", "alice")
	if err != nil {
		t.Fatal(err)
	}

	// A random maintainer can neither withdraw nor confirm.
	if _, err := svc.Withdraw(req.ID, "mallory", false); !errors.Is(err, ErrNotRevocable) {
		t.Fatalf("want ErrNotRevocable, got %v", err)
	}

	clk.advance(2 * time.Hour)
	if _, err := svc.Withdraw(req.ID, "alice", false); !errors.Is(err, ErrNotRevocable) {
		t.Fatalf("expired request must not be revocable: %v", err)
	}

	// Admin can still withdraw an expired request? No — window is closed.
	if _, err := svc.Withdraw(req.ID, "carol", true); !errors.Is(err, ErrNotRevocable) {
		t.Fatalf("expired request must not be revocable even for admin: %v", err)
	}
}

func TestAdminCanWithdrawPendingRequest(t *testing.T) {
	svc, _ := newTestService(t, time.Hour)
	uploadPkg(t, svc, "lib", "5.0", "alice")
	req, _, err := svc.RequestDeletion("lib", "5.0", "alice")
	if err != nil {
		t.Fatal(err)
	}
	withdrawn, err := svc.Withdraw(req.ID, "carol", true)
	if err != nil {
		t.Fatalf("admin withdraw: %v", err)
	}
	if withdrawn.Stage != store.StageWithdrawn {
		t.Fatalf("stage = %s", withdrawn.Stage)
	}
}

func TestStateSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	clk := &fakeClock{t: time.Date(2026, 11, 28, 8, 0, 0, 0, time.UTC)}
	svc, err := New(dir, Config{Cooldown: time.Hour, Now: clk.now})
	if err != nil {
		t.Fatal(err)
	}
	uploadPkg(t, svc, "lib", "6.0", "alice")
	req, _, err := svc.RequestDeletion("lib", "6.0", "alice")
	if err != nil {
		t.Fatal(err)
	}

	restarted, err := New(dir, Config{Cooldown: time.Hour, Now: clk.now})
	if err != nil {
		t.Fatal(err)
	}
	got, _, err := restarted.GetRequest(req.ID)
	if err != nil {
		t.Fatalf("request lost across restart: %v", err)
	}
	if got.Stage != store.StagePending || got.Name != "lib" || got.Version != "6.0" {
		t.Fatalf("unexpected restored request: %+v", got)
	}
	pkg, err := restarted.GetPackage("lib", "6.0")
	if err != nil || pkg.Status != store.StatusPending {
		t.Fatalf("unexpected restored package: %+v err=%v", pkg, err)
	}
}

func TestNewBuildAgainstPendingPackageIsAllowedButBlocksConfirm(t *testing.T) {
	svc, clk := newTestService(t, time.Hour)
	uploadPkg(t, svc, "lib", "7.0", "alice")
	req, _, err := svc.RequestDeletion("lib", "7.0", "alice")
	if err != nil {
		t.Fatal(err)
	}
	// A pipeline starting during the window can still use the package.
	build, err := svc.RegisterBuild("pipeline-2", []store.PackageRef{
		{Name: "lib", Version: "7.0"},
	})
	if err != nil {
		t.Fatalf("register build against pending package: %v", err)
	}
	clk.advance(2 * time.Hour)
	if _, _, err := svc.Confirm(req.ID, "carol"); !errors.As(err, new(*ErrReferenced)) {
		t.Fatalf("want ErrReferenced, got %v", err)
	}
	if _, err := svc.FinishBuild(build.ID, "failed"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.Confirm(req.ID, "carol"); err != nil {
		t.Fatalf("confirm after build ends: %v", err)
	}
}
