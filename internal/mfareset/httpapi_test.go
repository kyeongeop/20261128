package mfareset

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func newTestServer(now *time.Time) (*httptest.Server, *recorder) {
	rec := &recorder{}
	svc := NewService(NewStore(), rec, []byte("test-secret"), 24*time.Hour)
	svc.SetClock(func() time.Time { return *now })
	return httptest.NewServer(NewHandler(svc)), rec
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

func TestHTTPWorkflow(t *testing.T) {
	now := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	srv, _ := newTestServer(&now)
	defer srv.Close()
	base := srv.URL

	resp, created := doJSON(t, "POST", base+"/mfa-reset-requests", createRequest{
		UserID:        "emp-100",
		Reason:        "出差时手机遗失，认证器无法使用",
		NotifyChannel: NotifyEmail,
		EndConditions: []EndCondition{EndOnWindowExpiry, EndOnAdminRevoke},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create: %d %v", resp.StatusCode, created)
	}
	id := created["id"].(string)

	resp, approved := doJSON(t, "POST", base+"/mfa-reset-requests/"+id+"/approve", approveRequest{
		ApproverID: "admin-1", WindowMinutes: 60,
	})
	if resp.StatusCode != http.StatusOK || approved["status"] != string(StatusApproved) {
		t.Fatalf("approve: %d %v", resp.StatusCode, approved)
	}
	if approved["window"].(map[string]any)["token"] == "" {
		t.Fatal("expected recovery token in window")
	}

	resp, denied := doJSON(t, "POST", base+"/access-check", accessCheckRequest{
		UserID: "emp-100", Sensitivity: SensitivityHigh,
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("access-check high: %d %v", resp.StatusCode, denied)
	}
	resp, _ = doJSON(t, "POST", base+"/access-check", accessCheckRequest{
		UserID: "emp-100", Sensitivity: SensitivityNormal,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("access-check normal: %d", resp.StatusCode)
	}

	now = now.Add(2 * time.Hour)
	resp, done := doJSON(t, "POST", base+"/mfa-reset-requests/"+id+"/reregister", nil)
	if resp.StatusCode != http.StatusOK || done["status"] != string(StatusCompleted) {
		t.Fatalf("reregister: %d %v", resp.StatusCode, done)
	}

	resp, _ = doJSON(t, "POST", base+"/access-check", accessCheckRequest{
		UserID: "emp-100", Sensitivity: SensitivityHigh,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("access-check after completion: %d", resp.StatusCode)
	}
}

func TestHTTPErrorMapping(t *testing.T) {
	now := time.Now()
	srv, _ := newTestServer(&now)
	defer srv.Close()
	base := srv.URL

	resp, _ := doJSON(t, "GET", base+"/mfa-reset-requests/nope", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("get missing: %d", resp.StatusCode)
	}

	resp, _ = doJSON(t, "POST", base+"/mfa-reset-requests", createRequest{UserID: "x"})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid create: %d", resp.StatusCode)
	}

	resp, created := doJSON(t, "POST", base+"/mfa-reset-requests", createRequest{
		UserID: "emp-200", Reason: "丢失", NotifyChannel: NotifySMS,
		EndConditions: []EndCondition{EndOnWindowExpiry},
	})
	id := created["id"].(string)
	resp, _ = doJSON(t, "POST", base+"/mfa-reset-requests/"+id+"/reregister", nil)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("reregister pending: %d", resp.StatusCode)
	}
}
