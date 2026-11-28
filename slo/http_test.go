package slo

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func newIDPServer(t *testing.T) (*httptest.Server, *Manager, *testApp) {
	t.Helper()
	mgr := newTestManager(t)
	app := newTestApp(t, "app-http")
	if err := mgr.store.CreateApp(app.config); err != nil {
		t.Fatal(err)
	}
	mgr.store.RegisterSession("sess-1", "user-1", []string{"app-http"})
	return httptest.NewServer(NewServer(mgr)), mgr, app
}

func TestHTTPServerErrorBranches(t *testing.T) {
	server, _, _ := newIDPServer(t)
	defer server.Close()

	resp, err := http.Post(server.URL+"/slo/logout", "application/json",
		strings.NewReader("{not-json"))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("malformed body status = %d, want 400", resp.StatusCode)
	}
	resp.Body.Close()

	resp, err = http.Post(server.URL+"/slo/logout", "application/json",
		strings.NewReader(`{"session_id":""}`))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("empty session status = %d, want 400", resp.StatusCode)
	}
	resp.Body.Close()

	resp, err = http.Post(server.URL+"/slo/logout", "application/json",
		strings.NewReader(`{"session_id":"ghost"}`))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown session status = %d, want 404", resp.StatusCode)
	}
	resp.Body.Close()

	resp, err = http.Get(server.URL + "/slo/events/missing")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("missing event status = %d, want 404", resp.StatusCode)
	}
	resp.Body.Close()

	resp, err = http.Get(server.URL + "/slo/apps/unknown-app/events")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown app pull status = %d, want 404", resp.StatusCode)
	}
	resp.Body.Close()

	resp, err = http.Post(server.URL+"/slo/apps/app-http/events/missing/ack",
		"application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("ack missing event status = %d, want 404", resp.StatusCode)
	}
	resp.Body.Close()
}

func TestHTTPServerPullFlowAndMethodGuard(t *testing.T) {
	server, mgr, _ := newIDPServer(t)
	defer server.Close()

	flaky := &flakyApp{failUntil: 100}
	offline := httptest.NewServer(flaky.handler())
	defer offline.Close()
	appCfg, ok := mgr.store.GetApp("app-http")
	if !ok {
		t.Fatal("app-http missing")
	}
	appCfg.LogoutURL = offline.URL + "/backchannel-logout"
	mgr.store.UpdateApp(appCfg)

	appStore := NewAppStore("app-http", appCfg.Secret)

	status, err := mgr.InitiateLogout("sess-1")
	if err != nil {
		t.Fatal(err)
	}
	if got := status.Deliveries[0].State; got != DeliveryPending {
		t.Fatalf("delivery state = %q, want pending", got)
	}

	resp, err := http.Get(server.URL + "/slo/apps/app-http/events")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("pull status = %d", resp.StatusCode)
	}
	var backlog struct {
		Events []PullEvent `json:"events"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&backlog); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(backlog.Events) != 1 {
		t.Fatalf("backlog size = %d, want 1", len(backlog.Events))
	}

	ackBody, _ := json.Marshal(map[string]string{})
	resp, err = http.Post(server.URL+"/slo/apps/app-http/events/"+status.Event.ID+"/ack",
		"application/json", bytes.NewReader(ackBody))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("ack status = %d", resp.StatusCode)
	}
	resp.Body.Close()

	req, _ := http.NewRequest(http.MethodGet, server.URL+"/slo/logout", nil)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET logout status = %d, want 405", resp.StatusCode)
	}
	resp.Body.Close()

	handler := NewAppHandler(appStore, "idp-test")
	claims, err := handler.VerifyLogoutToken(backlog.Events[0].Token)
	if err != nil {
		t.Fatalf("pulled token must verify: %v", err)
	}
	if claims.JWTID != status.Event.ID || claims.SessionID != "sess-1" {
		t.Fatalf("unexpected claims: %+v", claims)
	}

	pulled, err := mgr.PullEvents("app-http")
	if err != nil {
		t.Fatal(err)
	}
	if len(pulled) != 0 {
		t.Fatalf("acked events must leave backlog, got %d", len(pulled))
	}

	if apps := mgr.store.ListApps(); len(apps) != 1 || apps[0].ID != "app-http" {
		t.Fatalf("ListApps = %+v", apps)
	}

	appHandler := NewAppHandler(appStore, "idp-test")
	rec := httptest.NewRecorder()
	appHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet,
		"/backchannel-logout", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("app handler GET status = %d, want 405", rec.Code)
	}

	rec = httptest.NewRecorder()
	appHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost,
		"/backchannel-logout", strings.NewReader("garbage")))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("app handler bad body status = %d, want 400", rec.Code)
	}
}
