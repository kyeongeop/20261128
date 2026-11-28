package console

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestRegisterVerifyAndReloadDevice(t *testing.T) {
	now := time.Date(2026, time.November, 28, 9, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "identity.json")
	service, err := NewService(path, State{
		Users: []User{{ID: "usr_001", Name: "Test User", MFAEnabled: true}},
	}, WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}

	registered, err := service.RegisterDevice("usr_001", RegisterDeviceInput{
		Name:     "Test Laptop",
		Platform: "Linux",
	})
	if err != nil {
		t.Fatalf("register device: %v", err)
	}
	if registered.CertificateStatus != CertificateMissing {
		t.Errorf("certificate status = %q, want missing", registered.CertificateStatus)
	}
	if registered.TrustStatus != TrustUnverified {
		t.Errorf("trust status = %q, want unverified", registered.TrustStatus)
	}
	if !containsString(registered.RiskFlags, RiskNeverVerified) {
		t.Errorf("risk flags = %v, want never_verified", registered.RiskFlags)
	}

	certificatePEM := testCertificatePEM(t, now.Add(-time.Hour), now.AddDate(1, 0, 0))
	verified, err := service.VerifyDevice("usr_001", registered.ID, VerifyDeviceInput{
		CertificatePEM: certificatePEM,
	})
	if err != nil {
		t.Fatalf("verify device: %v", err)
	}
	if verified.CertificateStatus != CertificateValid || verified.TrustStatus != TrustTrusted {
		t.Errorf("verified device certificate=%q trust=%q", verified.CertificateStatus, verified.TrustStatus)
	}
	if verified.LastVerifiedAt == nil || !verified.LastVerifiedAt.Equal(now) {
		t.Errorf("last verified = %v, want %v", verified.LastVerifiedAt, now)
	}

	reloaded, err := Open(path, WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	devices, err := reloaded.ListDevices("usr_001")
	if err != nil {
		t.Fatal(err)
	}
	if len(devices) != 1 {
		t.Fatalf("device count = %d, want 1", len(devices))
	}
	if devices[0].ID != registered.ID || devices[0].TrustStatus != TrustTrusted {
		t.Errorf("reloaded device = %+v", devices[0])
	}
}

func TestRegisterRejectsMalformedCertificate(t *testing.T) {
	service, err := NewService(filepath.Join(t.TempDir(), "identity.json"), State{
		Users: []User{{ID: "usr_001"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = service.RegisterDevice("usr_001", RegisterDeviceInput{
		Name:           "Broken Device",
		CertificatePEM: "not a certificate",
	})
	if !errors.Is(err, ErrValidation) {
		t.Fatalf("error = %v, want ErrValidation", err)
	}
}

func TestRevokeDeviceInvalidatesSessionsAndPushCredentials(t *testing.T) {
	now := time.Date(2026, time.November, 28, 9, 0, 0, 0, time.UTC)
	verified := now.Add(-time.Hour)
	state := State{
		Users: []User{{ID: "usr_001"}, {ID: "usr_002"}},
		Devices: []Device{
			{
				ID: "dev_owned", UserID: "usr_001", Name: "Owned", RegisteredAt: now.AddDate(0, -1, 0),
				LastVerifiedAt: &verified,
				Certificate: Certificate{
					NotBefore: ptr(now.AddDate(-1, 0, 0)), NotAfter: ptr(now.AddDate(1, 0, 0)),
				},
			},
			{
				ID: "dev_other", UserID: "usr_002", Name: "Other", RegisteredAt: now.AddDate(0, -1, 0),
				LastVerifiedAt: &verified,
				Certificate: Certificate{
					NotBefore: ptr(now.AddDate(-1, 0, 0)), NotAfter: ptr(now.AddDate(1, 0, 0)),
				},
			},
		},
		Sessions: []Session{
			{ID: "ses_1", UserID: "usr_001", DeviceID: "dev_owned", Active: true},
			{ID: "ses_2", UserID: "usr_001", DeviceID: "dev_owned", Active: true},
			{ID: "ses_3", UserID: "usr_001", DeviceID: "dev_owned", Active: false},
			{ID: "ses_4", UserID: "usr_002", DeviceID: "dev_other", Active: true},
		},
		PushCredentials: []PushCredential{
			{ID: "push_1", UserID: "usr_001", DeviceID: "dev_owned", Active: true},
			{ID: "push_2", UserID: "usr_001", DeviceID: "dev_owned", Active: true},
			{ID: "push_3", UserID: "usr_002", DeviceID: "dev_other", Active: true},
		},
	}
	path := filepath.Join(t.TempDir(), "identity.json")
	service, err := NewService(path, state, WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}

	if _, err := service.RevokeDevice("usr_002", "dev_owned", "not mine"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("cross-user revoke error = %v, want ErrForbidden", err)
	}

	result, err := service.RevokeDevice("usr_001", "dev_owned", "设备丢失")
	if err != nil {
		t.Fatalf("revoke device: %v", err)
	}
	if result.SessionsRevoked != 2 {
		t.Errorf("sessions revoked = %d, want 2", result.SessionsRevoked)
	}
	if result.PushCredentialsRevoked != 2 {
		t.Errorf("push credentials revoked = %d, want 2", result.PushCredentialsRevoked)
	}
	if result.Device.TrustStatus != TrustRevoked || result.Device.RevocationReason != "设备丢失" {
		t.Errorf("revoked device = %+v", result.Device)
	}

	persisted, err := loadState(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, session := range persisted.Sessions {
		if session.DeviceID == "dev_owned" && session.Active {
			t.Errorf("session %s is still active", session.ID)
		}
		if session.ID == "ses_4" && !session.Active {
			t.Errorf("unrelated session %s was revoked", session.ID)
		}
	}
	for _, credential := range persisted.PushCredentials {
		if credential.DeviceID == "dev_owned" && credential.Active {
			t.Errorf("push credential %s is still active", credential.ID)
		}
		if credential.ID == "push_3" && !credential.Active {
			t.Errorf("unrelated push credential %s was revoked", credential.ID)
		}
	}

	again, err := service.RevokeDevice("usr_001", "dev_owned", "")
	if err != nil {
		t.Fatalf("repeat revoke: %v", err)
	}
	if again.SessionsRevoked != 0 || again.PushCredentialsRevoked != 0 {
		t.Errorf("repeat revoke counts = %+v", again)
	}
	if again.Device.RevocationReason != "设备丢失" {
		t.Errorf("repeat revoke changed reason to %q", again.Device.RevocationReason)
	}
}
