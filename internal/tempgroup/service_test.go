package tempgroup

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

func (r *recorder) all() []Notification {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Notification, len(r.items))
	copy(out, r.items)
	return out
}

func (r *recorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.items)
}

func newTestSvc(now *time.Time) (*Service, *recorder) {
	rec := &recorder{}
	// 最长续期 72 小时，到期前 24 小时提醒。
	svc := NewService(NewStore(), rec, []byte("test-secret"), 72*time.Hour, 24*time.Hour)
	svc.SetClock(func() time.Time { return *now })
	return svc, rec
}

func mustGroup(t *testing.T, svc *Service) *Group {
	t.Helper()
	g, err := svc.CreateGroup("contractors", "外包人员组")
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func mustApp(t *testing.T, svc *Service, groupID, name string) *Application {
	t.Helper()
	a, err := svc.RegisterApp(name, "https://"+name+".example/hook", []string{groupID})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestAddMembershipValidation(t *testing.T) {
	now := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	svc, _ := newTestSvc(&now)
	g := mustGroup(t, svc)

	start := now.Add(time.Hour)
	expire := now.Add(48 * time.Hour)

	if _, err := svc.AddMembership(g.ID, "", "admin1", "项目支援", NotifyEmail, start, expire); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("empty user: %v", err)
	}
	if _, err := svc.AddMembership(g.ID, "u1", "", "项目支援", NotifyEmail, start, expire); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("empty created_by: %v", err)
	}
	if _, err := svc.AddMembership(g.ID, "u1", "admin1", "x", "pigeon", start, expire); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("bad channel: %v", err)
	}
	if _, err := svc.AddMembership(g.ID, "u1", "admin1", "x", NotifyEmail, expire, start); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expire before start: %v", err)
	}
	if _, err := svc.AddMembership("missing-group", "u1", "admin1", "x", NotifyEmail, start, expire); !errors.Is(err, ErrGroupNotFound) {
		t.Fatalf("unknown group: %v", err)
	}

	m, err := svc.AddMembership(g.ID, "u1", "admin1", "项目支援", NotifyEmail, start, expire)
	if err != nil {
		t.Fatal(err)
	}
	if m.Status != StatusScheduled {
		t.Fatalf("future start status = %s, want scheduled", m.Status)
	}
	if _, err := svc.AddMembership(g.ID, "u1", "admin1", "重复", NotifyEmail, start, expire); !errors.Is(err, ErrDuplicateMember) {
		t.Fatalf("duplicate membership: %v", err)
	}

	// 立即生效的资格应为 active。
	m2, err := svc.AddMembership(g.ID, "u2", "admin1", "项目支援", NotifySMS, now, expire)
	if err != nil {
		t.Fatal(err)
	}
	if m2.Status != StatusActive {
		t.Fatalf("immediate start status = %s, want active", m2.Status)
	}
}

func TestExpiryRemovesMemberAndNotifiesApps(t *testing.T) {
	now := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	svc, rec := newTestSvc(&now)
	g := mustGroup(t, svc)
	mustApp(t, svc, g.ID, "billing")
	mustApp(t, svc, g.ID, "wiki")

	m, err := svc.AddMembership(g.ID, "u1", "admin1", "项目支援", NotifyEmail,
		now, now.Add(8*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if !svc.IsMember(g.ID, "u1") {
		t.Fatal("user should be effective member before expiry")
	}

	now = now.Add(8 * time.Hour)
	got, err := svc.GetMembership(m.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != StatusExpired || got.ExpiredAt == nil {
		t.Fatalf("after expiry: %+v", got)
	}
	if svc.IsMember(g.ID, "u1") {
		t.Fatal("expired user must no longer be a member")
	}

	// 两个依赖应用都应收到事件并落地审计。
	events := svc.store.Events()
	if len(events) != 2 {
		t.Fatalf("app events = %d, want 2", len(events))
	}
	for _, n := range events {
		if n.Event != EventMembershipExpired || n.Application == nil {
			t.Fatalf("unexpected event: %+v", n)
		}
	}

	// 用户本人也收到到期通知，且失效区间已归档。
	var userNotified bool
	for _, n := range rec.all() {
		if n.To == "u1" && n.Subject == "临时组成员资格已到期" {
			userNotified = true
		}
	}
	if !userNotified {
		t.Fatal("member was not notified of expiry")
	}
	if len(got.History) != 1 || got.History[0].Reason != intervalExpired {
		t.Fatalf("history = %+v", got.History)
	}

	// 失效后同一用户可以重新加入，得到一条全新的资格。
	rejoin, err := svc.AddMembership(g.ID, "u1", "admin1", "二期支援", NotifyEmail,
		now, now.Add(2*time.Hour))
	if err != nil {
		t.Fatalf("rejoin after expiry should be allowed: %v", err)
	}
	if rejoin.ID == got.ID || len(rejoin.History) != 0 {
		t.Fatal("rejoin must create a fresh membership without old history")
	}
}

func TestReminderSentOnceBeforeExpiry(t *testing.T) {
	now := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	svc, rec := newTestSvc(&now)
	g := mustGroup(t, svc)

	m, err := svc.AddMembership(g.ID, "u9", "admin1", "支援", NotifySMS,
		now, now.Add(48*time.Hour))
	if err != nil {
		t.Fatal(err)
	}

	// 尚未进入提醒窗口（距到期 > 24h）。
	if sent := svc.SendReminders(); sent != 0 {
		t.Fatalf("early reminders = %d", sent)
	}
	now = now.Add(25 * time.Hour) // 距到期 23h，进入窗口
	if sent := svc.SendReminders(); sent != 1 {
		t.Fatalf("first reminder = %d, want 1", sent)
	}
	if sent := svc.SendReminders(); sent != 0 {
		t.Fatalf("duplicate reminder = %d", sent)
	}
	if m.ReminderSentFor == nil || !m.ReminderSentFor.Equal(m.ExpireAt) {
		t.Fatalf("reminder marker = %v", m.ReminderSentFor)
	}
	found := false
	for _, n := range rec.all() {
		if n.To == "u9" && n.Subject == "临时组成员资格即将到期" {
			found = true
		}
	}
	if !found {
		t.Fatal("reminder notification not sent")
	}
}

func TestRevokeNotifiesAppsAndArchives(t *testing.T) {
	now := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	svc, _ := newTestSvc(&now)
	g := mustGroup(t, svc)
	mustApp(t, svc, g.ID, "billing")

	m, _ := svc.AddMembership(g.ID, "u3", "admin1", "支援", NotifyEmail, now, now.Add(10*time.Hour))
	now = now.Add(2 * time.Hour)
	got, err := svc.Revoke(m.ID, "admin2")
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != StatusRevoked || got.RevokedAt == nil {
		t.Fatalf("after revoke: %+v", got)
	}
	if len(got.History) != 1 || got.History[0].Reason != intervalRevoked {
		t.Fatalf("history = %+v", got.History)
	}
	for _, n := range svc.store.Events() {
		if n.Event != EventMembershipRevoked {
			t.Fatalf("event = %s", n.Event)
		}
	}
	if _, err := svc.Revoke(m.ID, "admin2"); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("double revoke: %v", err)
	}
	if _, err := svc.Revoke(m.ID, ""); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("revoke without approver: %v", err)
	}
}

func TestScheduledMembershipActivatesAndRevokesWithoutHistory(t *testing.T) {
	now := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	svc, _ := newTestSvc(&now)
	g := mustGroup(t, svc)

	// 开始时间在未来：生效前撤销，不应产生历史授权区间。
	m, _ := svc.AddMembership(g.ID, "u4", "admin1", "支援", NotifyEmail,
		now.Add(2*time.Hour), now.Add(10*time.Hour))
	got, err := svc.Revoke(m.ID, "admin1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != StatusRevoked || len(got.History) != 0 {
		t.Fatalf("scheduled revoke: %+v", got)
	}

	// 计划资格到达开始时间后自动生效。
	m2, _ := svc.AddMembership(g.ID, "u5", "admin1", "支援", NotifyEmail,
		now.Add(2*time.Hour), now.Add(10*time.Hour))
	now = now.Add(3 * time.Hour)
	got2, _ := svc.GetMembership(m2.ID)
	if got2.Status != StatusActive || !svc.IsMember(g.ID, "u5") {
		t.Fatalf("scheduled did not activate: %+v", got2)
	}
}
