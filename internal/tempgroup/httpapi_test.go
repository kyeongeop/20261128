package tempgroup

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func newTestServer(now *time.Time) (*httptest.Server, *Service) {
	rec := &recorder{}
	svc := NewService(NewStore(), rec, []byte("test-secret"), 72*time.Hour, 24*time.Hour)
	svc.SetClock(func() time.Time { return *now })
	return httptest.NewServer(NewHandler(svc)), svc
}

func doJSON(t *testing.T, method, url string, body any) (*http.Response, map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req, err := http.NewRequest(method, url, &buf)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp, out
}

func TestHTTPMembershipLifecycle(t *testing.T) {
	now := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	srv, _ := newTestServer(&now)
	defer srv.Close()
	base := srv.URL

	resp, g := doJSON(t, "POST", base+"/groups", createGroupRequest{Name: "contractors"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create group: %d %v", resp.StatusCode, g)
	}
	groupID := g["id"].(string)

	resp, app := doJSON(t, "POST", base+"/applications", registerAppRequest{
		Name: "billing", WebhookURL: "https://billing/hook", DependsOn: []string{groupID},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("register app: %d %v", resp.StatusCode, app)
	}

	expire := now.Add(8 * time.Hour)
	resp, m := doJSON(t, "POST", base+"/groups/"+groupID+"/memberships", membershipRequest{
		UserID: "emp-1", CreatedBy: "admin-1", Reason: "项目支援",
		Channel: NotifyEmail, StartAt: now, ExpireAt: expire,
	})
	if resp.StatusCode != http.StatusCreated || m["status"] != string(StatusActive) {
		t.Fatalf("add membership: %d %v", resp.StatusCode, m)
	}
	mid := m["id"].(string)

	// 续期申请 -> 审批通过，到期时间被延长。
	newExpiry := expire.Add(24 * time.Hour)
	resp, rn := doJSON(t, "POST", base+"/memberships/"+mid+"/renewals",
		renewalRequestBody{Reason: "延期", RequestedExpiry: newExpiry})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("request renewal: %d %v", resp.StatusCode, rn)
	}
	rid := rn["id"].(string)
	resp, approved := doJSON(t, "POST", base+"/renewals/"+rid+"/approve",
		approveRenewalRequest{ApproverID: "admin-2"})
	if resp.StatusCode != http.StatusOK || approved["status"] != string(RenewalApproved) {
		t.Fatalf("approve renewal: %d %v", resp.StatusCode, approved)
	}
	if approved["token"] == "" {
		t.Fatal("renewal token missing")
	}

	resp, got := doJSON(t, "GET", base+"/memberships/"+mid, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get membership: %d", resp.StatusCode)
	}
	history := got["history"].([]any)
	if len(history) != 1 {
		t.Fatalf("history = %v", history)
	}

	// 维护一轮：进入提醒窗口，发送 1 条提醒。
	now = newExpiry.Add(-23 * time.Hour)
	resp, run := doJSON(t, "POST", base+"/maintenance/run", nil)
	if resp.StatusCode != http.StatusOK || run["reminders_sent"].(float64) != 1 {
		t.Fatalf("maintenance reminder: %d %v", resp.StatusCode, run)
	}

	// 到期后再维护：自动移除，依赖应用收到事件。
	now = newExpiry
	resp, run = doJSON(t, "POST", base+"/maintenance/run", nil)
	if resp.StatusCode != http.StatusOK || run["expired_memberships"].(float64) != 1 {
		t.Fatalf("maintenance expiry: %d %v", resp.StatusCode, run)
	}
	resp, expired := doJSON(t, "GET", base+"/memberships/"+mid, nil)
	if resp.StatusCode != http.StatusOK || expired["status"] != string(StatusExpired) {
		t.Fatalf("after maintenance: %d %v", resp.StatusCode, expired)
	}

	// 用户已不在有效成员视图中。
	resp, list := doJSON(t, "GET", base+"/users/emp-1/memberships", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("effective memberships: %d", resp.StatusCode)
	}
	if len(list["memberships"].([]any)) != 0 {
		t.Fatalf("expired user still listed: %v", list)
	}

	// 失效资格不能再续。
	resp, fail := doJSON(t, "POST", base+"/memberships/"+mid+"/renewals",
		renewalRequestBody{Reason: "补续", RequestedExpiry: newExpiry.Add(time.Hour)})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("renew lapsed = %d %v", resp.StatusCode, fail)
	}
}

func TestHTTPErrorMapping(t *testing.T) {
	now := time.Now()
	srv, _ := newTestServer(&now)
	defer srv.Close()
	base := srv.URL

	resp, _ := doJSON(t, "GET", base+"/groups/nope", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("missing group: %d", resp.StatusCode)
	}

	resp, g := doJSON(t, "POST", base+"/groups", createGroupRequest{Name: "g1"})
	groupID := g["id"].(string)

	// 无效输入：到期时间早于开始时间。
	resp, bad := doJSON(t, "POST", base+"/groups/"+groupID+"/memberships", membershipRequest{
		UserID: "u1", CreatedBy: "a1", Channel: NotifyEmail,
		StartAt: now.Add(2 * time.Hour), ExpireAt: now.Add(time.Hour),
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid membership: %d %v", resp.StatusCode, bad)
	}

	// 应用依赖不存在的组：400。
	resp, badApp := doJSON(t, "POST", base+"/applications", registerAppRequest{
		Name: "x", DependsOn: []string{"missing"},
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid app: %d %v", resp.StatusCode, badApp)
	}

	// 撤销不存在的资格：404；缺少审批人：400。
	resp, _ = doJSON(t, "POST", base+"/memberships/nope/revoke", revokeRequest{ApproverID: "a1"})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("revoke missing: %d", resp.StatusCode)
	}

	_, mem := doJSON(t, "POST", base+"/groups/"+groupID+"/memberships", membershipRequest{
		UserID: "u2", CreatedBy: "a1", Channel: NotifySMS,
		StartAt: now, ExpireAt: now.Add(2 * time.Hour),
	})
	mid := mem["id"].(string)
	resp, _ = doJSON(t, "POST", base+"/memberships/"+mid+"/revoke", revokeRequest{})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("revoke without approver: %d", resp.StatusCode)
	}

	// 重复加入：400。
	resp, dup := doJSON(t, "POST", base+"/groups/"+groupID+"/memberships", membershipRequest{
		UserID: "u2", CreatedBy: "a1", Channel: NotifySMS,
		StartAt: now, ExpireAt: now.Add(2 * time.Hour),
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("duplicate: %d %v", resp.StatusCode, dup)
	}

	// 撤销成功后再次撤销：409。
	resp, _ = doJSON(t, "POST", base+"/memberships/"+mid+"/revoke", revokeRequest{ApproverID: "a1"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first revoke: %d", resp.StatusCode)
	}
	resp, _ = doJSON(t, "POST", base+"/memberships/"+mid+"/revoke", revokeRequest{ApproverID: "a1"})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("double revoke: %d", resp.StatusCode)
	}
}
