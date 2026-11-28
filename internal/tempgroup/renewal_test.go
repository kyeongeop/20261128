package tempgroup

import (
	"errors"
	"testing"
	"time"
)

func TestRenewalApprovalExtendsAndArchivesHistory(t *testing.T) {
	now := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	svc, rec := newTestSvc(&now)
	g := mustGroup(t, svc)

	originalExpiry := now.Add(48 * time.Hour)
	m, err := svc.AddMembership(g.ID, "u1", "admin1", "项目支援", NotifyEmail, now, originalExpiry)
	if err != nil {
		t.Fatal(err)
	}

	requested := originalExpiry.Add(24 * time.Hour)
	rn, err := svc.RequestRenewal(m.ID, "项目延期一周", requested)
	if err != nil {
		t.Fatal(err)
	}
	if rn.Status != RenewalPending || rn.UserID != "u1" {
		t.Fatalf("renewal = %+v", rn)
	}

	approved, err := svc.ApproveRenewal(rn.ID, "admin2")
	if err != nil {
		t.Fatal(err)
	}
	if approved.Status != RenewalApproved || approved.Token == "" {
		t.Fatalf("approved = %+v", approved)
	}

	got, _ := svc.GetMembership(m.ID)
	if !got.ExpireAt.Equal(requested) {
		t.Fatalf("expire = %s, want %s", got.ExpireAt, requested)
	}
	// 当前区间起点接续旧到期时间，旧区间作为不可变历史保留。
	if !got.StartAt.Equal(originalExpiry) {
		t.Fatalf("new start = %s, want %s", got.StartAt, originalExpiry)
	}
	if len(got.History) != 1 {
		t.Fatalf("history = %+v", got.History)
	}
	h := got.History[0]
	if h.Reason != intervalRenewed || !h.End.Equal(originalExpiry) {
		t.Fatalf("archived interval = %+v", h)
	}

	// 续期凭证与资格、新到期时间绑定，密钥/参数变化都会校验失败。
	if !svc.VerifyRenewalToken(got.ID, "u1", requested, approved.Token) {
		t.Fatal("valid renewal token failed verification")
	}
	if svc.VerifyRenewalToken(got.ID, "u1", originalExpiry, approved.Token) {
		t.Fatal("token must not validate against old expiry")
	}

	// 续期产生新到期时间，提醒标记重置，可再次提醒。
	if got.ReminderSentFor != nil {
		t.Fatal("reminder marker should reset after renewal")
	}

	// 审批通过通知已发送。
	found := false
	for _, n := range rec.all() {
		if n.To == "u1" && n.Subject == "临时组成员资格续期已批准" {
			found = true
		}
	}
	if !found {
		t.Fatal("renewal approval notification missing")
	}
}

func TestManualExtensionCannotReviveLapsedMembership(t *testing.T) {
	now := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	svc, _ := newTestSvc(&now)
	g := mustGroup(t, svc)

	m, _ := svc.AddMembership(g.ID, "u2", "admin1", "支援", NotifyEmail, now, now.Add(8*time.Hour))

	// 到期后不能再提交续期申请。
	now = now.Add(9 * time.Hour)
	lapsed, _ := svc.GetMembership(m.ID)
	if lapsed.Status != StatusExpired {
		t.Fatalf("status = %s", lapsed.Status)
	}
	if _, err := svc.RequestRenewal(m.ID, "想补续", now.Add(24*time.Hour)); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("renew expired membership: %v", err)
	}

	// 审批期间到期：挂起的续期申请也不能复活资格，历史区间保持失效。
	m2, _ := svc.AddMembership(g.ID, "u3", "admin1", "支援", NotifyEmail, now, now.Add(4*time.Hour))
	rn, _ := svc.RequestRenewal(m2.ID, "待审批", now.Add(28*time.Hour))
	now = now.Add(5 * time.Hour)
	if _, err := svc.ApproveRenewal(rn.ID, "admin2"); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("approve after expiry: %v", err)
	}
	got, _ := svc.GetMembership(m2.ID)
	if got.Status != StatusExpired {
		t.Fatalf("status = %s, want expired", got.Status)
	}
	if len(got.History) != 1 || got.History[0].Reason != intervalExpired {
		t.Fatalf("lapsed history must stay intact: %+v", got.History)
	}

	// 被撤销的资格同样不能续期。
	m3, _ := svc.AddMembership(g.ID, "u4", "admin1", "支援", NotifyEmail, now, now.Add(4*time.Hour))
	revoked, _ := svc.Revoke(m3.ID, "admin2")
	if _, err := svc.RequestRenewal(revoked.ID, "恢复", now.Add(10*time.Hour)); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("renew revoked membership: %v", err)
	}
}

func TestRenewalValidationAndRejection(t *testing.T) {
	now := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	svc, _ := newTestSvc(&now)
	g := mustGroup(t, svc)

	m, _ := svc.AddMembership(g.ID, "u5", "admin1", "支援", NotifyEmail, now, now.Add(10*time.Hour))

	// 期望到期时间必须晚于当前到期时间。
	if _, err := svc.RequestRenewal(m.ID, "缩短", now.Add(5*time.Hour)); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("shorter renewal: %v", err)
	}

	// 超过单次最长延长（72h）的申请审批被拒。
	rn, err := svc.RequestRenewal(m.ID, "想延 100 小时", now.Add(10*time.Hour).Add(100*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ApproveRenewal(rn.ID, "admin2"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("over max renewal: %v", err)
	}
	if _, err := svc.ApproveRenewal(rn.ID, ""); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("missing approver: %v", err)
	}

	// 驳回后资格到期时间不变，且不能重复处理。
	rn2, _ := svc.RequestRenewal(m.ID, "合理延长", now.Add(20*time.Hour))
	rejected, err := svc.RejectRenewal(rn2.ID, "admin2", "预算不足")
	if err != nil {
		t.Fatal(err)
	}
	if rejected.Status != RenewalRejected || rejected.ApproverID != "admin2" {
		t.Fatalf("rejected = %+v", rejected)
	}
	got, _ := svc.GetMembership(m.ID)
	if !got.ExpireAt.Equal(now.Add(10 * time.Hour)) {
		t.Fatalf("expiry changed after rejection: %s", got.ExpireAt)
	}
	if len(got.History) != 0 {
		t.Fatalf("rejection must not archive interval: %+v", got.History)
	}
	if _, err := svc.ApproveRenewal(rn2.ID, "admin2"); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("re-decide renewal: %v", err)
	}
}

func TestRenewalThenExpiryKeepsFullHistory(t *testing.T) {
	now := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	svc, _ := newTestSvc(&now)
	g := mustGroup(t, svc)
	mustApp(t, svc, g.ID, "billing")

	firstExpiry := now.Add(10 * time.Hour)
	m, _ := svc.AddMembership(g.ID, "u6", "admin1", "支援", NotifyEmail, now, firstExpiry)
	rn, _ := svc.RequestRenewal(m.ID, "延期", firstExpiry.Add(10*time.Hour))
	if _, err := svc.ApproveRenewal(rn.ID, "admin2"); err != nil {
		t.Fatal(err)
	}

	// 新到期时间到达后自动移除，历史里同时保留续期区间与到期区间。
	now = firstExpiry.Add(10 * time.Hour)
	got, err := svc.GetMembership(m.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != StatusExpired {
		t.Fatalf("status = %s", got.Status)
	}
	if len(got.History) != 2 {
		t.Fatalf("history = %+v", got.History)
	}
	if got.History[0].Reason != intervalRenewed || got.History[1].Reason != intervalExpired {
		t.Fatalf("history reasons = %+v", got.History)
	}
	// 失效归档不可被后续操作覆盖：尝试续期被拒绝，历史长度不变。
	if _, err := svc.RequestRenewal(m.ID, "再续", now.Add(time.Hour)); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("renew after final expiry: %v", err)
	}
	again, _ := svc.GetMembership(m.ID)
	if len(again.History) != 2 {
		t.Fatal("history must be immutable after expiry")
	}
}
