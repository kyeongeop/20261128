package console

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHTTPDeviceTrustWorkflow(t *testing.T) {
	now := time.Date(2026, time.November, 28, 9, 0, 0, 0, time.UTC)
	verified := now.Add(-time.Hour)
	state := State{
		Users: []User{
			{ID: "usr_001", Name: "Lin Wei", Email: "lin@example.com", MFAEnabled: true},
			{ID: "usr_002", Name: "Chen Yu", Email: "chen@example.com"},
		},
		Devices: []Device{
			{
				ID: "dev_existing", UserID: "usr_001", Name: "Existing Laptop",
				RegisteredAt: now.AddDate(0, -1, 0), LastVerifiedAt: &verified,
				Certificate: Certificate{
					NotBefore: ptr(now.AddDate(-1, 0, 0)), NotAfter: ptr(now.AddDate(1, 0, 0)),
				},
			},
		},
		Sessions: []Session{
			{ID: "ses_1", UserID: "usr_001", DeviceID: "dev_existing", Active: true},
		},
		PushCredentials: []PushCredential{
			{ID: "push_1", UserID: "usr_001", DeviceID: "dev_existing", Active: true},
		},
	}
	service, err := NewService(
		filepath.Join(t.TempDir(), "identity.json"),
		state,
		WithClock(func() time.Time { return now }),
	)
	if err != nil {
		t.Fatal(err)
	}
	handler := NewServer(service, "usr_001")

	response := performRequest(handler, http.MethodGet, "/api/me", "", "")
	if response.Code != http.StatusOK {
		t.Fatalf("GET /api/me status = %d: %s", response.Code, response.Body.String())
	}
	var user User
	decodeResponse(t, response, &user)
	if !user.MFAEnabled {
		t.Error("MFA status was not returned")
	}

	response = performRequest(handler, http.MethodGet, "/api/devices", "usr_001", "")
	if response.Code != http.StatusOK {
		t.Fatalf("GET devices status = %d: %s", response.Code, response.Body.String())
	}
	var devices []DeviceView
	decodeResponse(t, response, &devices)
	if len(devices) != 1 || devices[0].ID != "dev_existing" {
		t.Fatalf("devices = %+v", devices)
	}

	registerBody := `{"name":"New Phone","platform":"Android 16"}`
	response = performRequest(handler, http.MethodPost, "/api/devices", "usr_001", registerBody)
	if response.Code != http.StatusCreated {
		t.Fatalf("POST device status = %d: %s", response.Code, response.Body.String())
	}
	var registered DeviceView
	decodeResponse(t, response, &registered)
	if registered.TrustStatus != TrustUnverified || registered.CertificateStatus != CertificateMissing {
		t.Errorf("registered device = %+v", registered)
	}

	response = performRequest(
		handler, http.MethodPost, "/api/devices/"+registered.ID+"/verify", "usr_001", "",
	)
	if response.Code != http.StatusOK {
		t.Fatalf("verify status = %d: %s", response.Code, response.Body.String())
	}
	var verifiedDevice DeviceView
	decodeResponse(t, response, &verifiedDevice)
	if verifiedDevice.LastVerifiedAt == nil {
		t.Error("last_verified_at was not populated")
	}

	response = performRequest(
		handler, http.MethodPost, "/api/devices/dev_existing/revoke", "usr_002",
		`{"reason":"not mine"}`,
	)
	if response.Code != http.StatusForbidden {
		t.Fatalf("cross-user revoke status = %d: %s", response.Code, response.Body.String())
	}

	response = performRequest(
		handler, http.MethodPost, "/api/devices/dev_existing/revoke", "usr_001",
		`{"reason":"设备丢失"}`,
	)
	if response.Code != http.StatusOK {
		t.Fatalf("revoke status = %d: %s", response.Code, response.Body.String())
	}
	var result RevokeResult
	decodeResponse(t, response, &result)
	if result.SessionsRevoked != 1 || result.PushCredentialsRevoked != 1 {
		t.Errorf("revoke result = %+v", result)
	}
	if result.Device.TrustStatus != TrustRevoked {
		t.Errorf("revoked trust status = %q", result.Device.TrustStatus)
	}
}

func TestHTTPAuthenticationAndStaticConsole(t *testing.T) {
	service, err := NewService(filepath.Join(t.TempDir(), "identity.json"), State{
		Users: []User{{ID: "usr_001", Name: "Lin Wei", MFAEnabled: true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	handler := NewServer(service, "")

	response := performRequest(handler, http.MethodGet, "/api/devices", "unknown", "")
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unknown user status = %d, want 401", response.Code)
	}

	response = performRequest(handler, http.MethodGet, "/", "", "")
	if response.Code != http.StatusOK {
		t.Fatalf("GET / status = %d", response.Code)
	}
	if !strings.Contains(response.Header().Get("Content-Type"), "text/html") {
		t.Errorf("content type = %q", response.Header().Get("Content-Type"))
	}
	if response.Header().Get("Content-Security-Policy") == "" {
		t.Error("missing Content-Security-Policy")
	}
	if !strings.Contains(response.Body.String(), "设备信任状态") {
		t.Error("console page does not contain device trust heading")
	}
}

func performRequest(handler http.Handler, method, path, userID, body string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	if userID != "" {
		request.Header.Set("X-User-ID", userID)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func decodeResponse(t *testing.T, response *httptest.ResponseRecorder, destination any) {
	t.Helper()
	if err := json.Unmarshal(response.Body.Bytes(), destination); err != nil {
		t.Fatalf("decode response: %v\n%s", err, response.Body.String())
	}
}
