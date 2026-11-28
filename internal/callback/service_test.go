package callback

import (
	"errors"
	"path/filepath"
	"reflect"
	"testing"
)

func newTestService(t *testing.T) *Service {
	t.Helper()
	store, err := OpenStore(filepath.Join(t.TempDir(), "apps.json"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	svc, err := NewService(store, testWhitelist(t), []byte("test-secret"))
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	return svc
}

func TestRegisterNormalizesAndReportsDiffs(t *testing.T) {
	svc := newTestService(t)
	app, results, err := svc.Register("app1", "App One",
		[]string{"HTTPS://CRM.Apps.Example.COM:443/oidc/callback"}, "admin")
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	want := "https://crm.apps.example.com/oidc/callback"
	if !reflect.DeepEqual(app.RedirectURIs, []string{want}) {
		t.Errorf("redirect URIs = %v, want [%s]", app.RedirectURIs, want)
	}
	if len(results) != 1 || len(results[0].Warnings) == 0 {
		t.Fatalf("expected normalization warnings, got %+v", results)
	}
	if results[0].MatchedBy == nil || results[0].MatchedBy.Host != "apps.example.com" {
		t.Errorf("expected match via apps.example.com rule, got %+v", results[0].MatchedBy)
	}
	audits := svc.store.Audits()
	if len(audits) != 1 || audits[0].Action != "create" {
		t.Fatalf("expected one create audit, got %+v", audits)
	}
	if audits[0].Before != nil || !reflect.DeepEqual(audits[0].After, []string{want}) {
		t.Errorf("audit before/after = %v/%v", audits[0].Before, audits[0].After)
	}
}

func TestRegisterRejectsNonWhitelistedHost(t *testing.T) {
	svc := newTestService(t)
	_, _, err := svc.Register("app1", "App", []string{"https://evil.net/cb"}, "admin")
	if !errors.Is(err, ErrNotWhitelisted) {
		t.Fatalf("expected ErrNotWhitelisted, got %v", err)
	}
}

func TestUpdateRequiresConfirmationAndKeepsBeforeAfter(t *testing.T) {
	svc := newTestService(t)
	if _, _, err := svc.Register("app1", "App",
		[]string{"https://sso.example.com/cb"}, "admin"); err != nil {
		t.Fatalf("register: %v", err)
	}
	change, err := svc.PrepareUpdate("app1",
		[]string{"https://crm.apps.example.com/cb"}, "admin2")
	if err != nil {
		t.Fatalf("prepare update: %v", err)
	}
	if !reflect.DeepEqual(change.Before, []string{"https://sso.example.com/cb"}) {
		t.Errorf("before = %v", change.Before)
	}
	if !reflect.DeepEqual(change.After, []string{"https://crm.apps.example.com/cb"}) {
		t.Errorf("after = %v", change.After)
	}
	if got := svc.store.GetApp("app1").RedirectURIs; !reflect.DeepEqual(got, change.Before) {
		t.Fatalf("URIs changed before confirmation: %v", got)
	}
	app, audit, err := svc.ConfirmUpdate("app1", change.ConfirmToken)
	if err != nil {
		t.Fatalf("confirm update: %v", err)
	}
	if !reflect.DeepEqual(app.RedirectURIs, change.After) {
		t.Errorf("URIs after confirm = %v", app.RedirectURIs)
	}
	if audit.Action != "update" || audit.Actor != "admin2" {
		t.Errorf("audit = %+v", audit)
	}
	if !reflect.DeepEqual(audit.Before, change.Before) || !reflect.DeepEqual(audit.After, change.After) {
		t.Errorf("audit before/after = %v/%v", audit.Before, audit.After)
	}
	if _, _, err := svc.ConfirmUpdate("app1", change.ConfirmToken); err == nil {
		t.Error("reused confirmation token should fail")
	}
}

func TestConfirmRejectsWrongToken(t *testing.T) {
	svc := newTestService(t)
	if _, _, err := svc.Register("app1", "App",
		[]string{"https://sso.example.com/cb"}, "admin"); err != nil {
		t.Fatalf("register: %v", err)
	}
	if _, err := svc.PrepareUpdate("app1", []string{"https://crm.apps.example.com/cb"}, "admin"); err != nil {
		t.Fatalf("prepare: %v", err)
	}
	if _, _, err := svc.ConfirmUpdate("app1", "deadbeef"); err == nil {
		t.Error("forged token should be rejected")
	}
}
