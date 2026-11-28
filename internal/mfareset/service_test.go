package mfareset

import (
	"errors"
	"sync"
	"testing"
	"time"
)

type recorder struct {
	mu    sync.Mutex
	items []Notification
}

func (r *recorder) Notify(n Notification) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.items = append(r.items, n)
	return nil
}

func (r *recorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.items)
}

func newTestSvc(now *time.Time) (*Service, *recorder) {
	rec := &recorder{}
	svc := NewService(NewStore(), rec, []byte("test-secret"), 24*time.Hour)
	svc.SetClock(func() time.Time { return *now })
	return svc, rec
}

var allEnds = []EndCondition{EndOnWindowExpiry, EndOnReregister, EndOnAdminRevoke}

func TestSubmitValidation(t *testing.T) {
	now := time.Now()
	svc, _ := newTestSvc(&now)

	if _, err := svc.Submit("", "丢失手机", NotifyEmail, allEnds); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("empty user: %v", err)
	}
	if _, err := svc.Submit("u1", "", NotifyEmail, allEnds); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("empty reason: %v", err)
	}
	if _, err := svc.Submit("u1", "丢失手机", "pigeon", allEnds); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("bad channel: %v", err)
	}
	if _, err := svc.Submit("u1", "丢失手机", NotifyEmail, nil); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("no end conditions: %v", err)
	}
	if _, err := svc.Submit("u1", "丢失手机", NotifyEmail, []EndCondition{"magic"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("bad end condition: %v", err)
	}
}

func TestFullWorkflowExpiryThenReregister(t *testing.T) {
	now := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	svc, rec := newTestSvc(&now)

	r, err := svc.Submit("u1", "手机遗失，认证器不可用", NotifySMS, allEnds)
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != StatusPending {
		t.Fatalf("status = %s", r.Status)
	}

	if _, err := svc.Approve(r.ID, "admin1", 2*time.Hour); err != nil {
		t.Fatal(err)
	}
	if r.Status != StatusApproved || r.Window == nil || r.Window.Token == "" {
		t.Fatalf("after approve: %+v", r)
	}

	// 窗口期内：高敏感应用拒绝，普通应用放行
	if err := svc.CheckAccess("u1", SensitivityHigh); !errors.Is(err, ErrHighSensitivity) {
		t.Fatalf("high sensitivity should be denied: %v", err)
	}
	if err := svc.CheckAccess("u1", SensitivityNormal); err != nil {
		t.Fatalf("normal app should be allowed: %v", err)
	}

	// 窗口结束后：状态推进为 expired，高敏感恢复访问，可重新注册
	now = now.Add(3 * time.Hour)
	got, err := svc.Get(r.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != StatusExpired {
		t.Fatalf("status after expiry = %s", got.Status)
	}
	if err := svc.CheckAccess("u1", SensitivityHigh); err != nil {
		t.Fatalf("high sensitivity after expiry: %v", err)
	}

	done, err := svc.Reregister(r.ID)
	if err != nil {
		t.Fatal(err)
	}
	if done.Status != StatusCompleted || done.CompletedAt == nil {
		t.Fatalf("after reregister: %+v", done)
	}
	if rec.count() < 4 {
		t.Fatalf("expected notifications for submit/approve/expire/reregister, got %d", rec.count())
	}
}

func TestRejectAndInvalidTransitions(t *testing.T) {
	now := time.Now()
	svc, _ := newTestSvc(&now)

	r, _ := svc.Submit("u2", "认证器损坏", NotifyEmail, allEnds)
	if _, err := svc.Reject(r.ID, "admin1", "原因不充分，请补充证明"); err != nil {
		t.Fatal(err)
	}
	if r.Status != StatusRejected {
		t.Fatalf("status = %s", r.Status)
	}
	if _, err := svc.Approve(r.ID, "admin1", time.Hour); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("approve rejected: %v", err)
	}
	if _, err := svc.Reregister(r.ID); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("reregister rejected: %v", err)
	}
}

func TestApproveWindowBounds(t *testing.T) {
	now := time.Now()
	svc, _ := newTestSvc(&now)

	r, _ := svc.Submit("u3", "手机丢失", NotifyEmail, allEnds)
	if _, err := svc.Approve(r.ID, "admin1", 0); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("zero window: %v", err)
	}
	if _, err := svc.Approve(r.ID, "admin1", 25*time.Hour); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("over max window: %v", err)
	}
	if _, err := svc.Approve(r.ID, "", time.Hour); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("missing approver: %v", err)
	}
}

func TestRevokeRequiresEndCondition(t *testing.T) {
	now := time.Now()
	svc, _ := newTestSvc(&now)

	r1, _ := svc.Submit("u4", "丢失", NotifyEmail, []EndCondition{EndOnWindowExpiry})
	svc.Approve(r1.ID, "admin1", time.Hour)
	if _, err := svc.Revoke(r1.ID, "admin1"); !errors.Is(err, ErrWindowNotAllowed) {
		t.Fatalf("revoke without admin_revoke condition: %v", err)
	}

	r2, _ := svc.Submit("u5", "丢失", NotifyEmail, allEnds)
	svc.Approve(r2.ID, "admin1", time.Hour)
	got, err := svc.Revoke(r2.ID, "admin1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != StatusRevoked || got.Window != nil {
		t.Fatalf("after revoke: %+v", got)
	}
	if err := svc.CheckAccess("u5", SensitivityHigh); err != nil {
		t.Fatalf("revoked user should access high sensitivity: %v", err)
	}
}

func TestEarlyReregisterRequiresCondition(t *testing.T) {
	now := time.Now()
	svc, _ := newTestSvc(&now)

	r1, _ := svc.Submit("u6", "丢失", NotifyEmail, []EndCondition{EndOnWindowExpiry})
	svc.Approve(r1.ID, "admin1", time.Hour)
	if _, err := svc.Reregister(r1.ID); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("early reregister without condition: %v", err)
	}

	r2, _ := svc.Submit("u7", "丢失", NotifyEmail, allEnds)
	svc.Approve(r2.ID, "admin1", time.Hour)
	got, err := svc.Reregister(r2.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != StatusCompleted {
		t.Fatalf("status = %s", got.Status)
	}
	if err := svc.CheckAccess("u7", SensitivityHigh); err != nil {
		t.Fatalf("completed user should access high sensitivity: %v", err)
	}
}

func TestTokenDeterministicAndSigned(t *testing.T) {
	now := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	svc, _ := newTestSvc(&now)

	r, _ := svc.Submit("u8", "丢失", NotifyEmail, allEnds)
	svc.Approve(r.ID, "admin1", time.Hour)
	want := svc.signToken(r.ID, "u8", r.Window.End)
	if r.Window.Token != want {
		t.Fatalf("token mismatch: %s != %s", r.Window.Token, want)
	}

	other := NewService(NewStore(), nil, []byte("other-secret"), 24*time.Hour)
	if other.signToken(r.ID, "u8", r.Window.End) == want {
		t.Fatal("token must depend on secret")
	}
}
