package identity

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"enterpriseidentity/internal/samlmeta"
)

func TestCertificateOverlapAndAutomaticExpiry(t *testing.T) {
	now := time.Date(2026, 1, 10, 12, 0, 0, 0, time.UTC)
	clock := now
	store, err := NewStore("", func() time.Time { return clock })
	if err != nil {
		t.Fatalf("NewStore() error = %v", err)
	}

	oldCertificate := samlmeta.SigningCertificate{
		FingerprintSHA256: "old-certificate",
		Subject:           "old-idp-cert",
		NotBefore:         now.Add(-24 * time.Hour),
		NotAfter:          now.Add(48 * time.Hour),
	}
	newCertificate := samlmeta.SigningCertificate{
		FingerprintSHA256: "new-certificate",
		Subject:           "new-idp-cert",
		NotBefore:         now,
		NotAfter:          now.Add(96 * time.Hour),
	}
	metadata := func(certificates ...samlmeta.SigningCertificate) *samlmeta.Metadata {
		validUntil := now.Add(10 * 24 * time.Hour)
		return &samlmeta.Metadata{
			EntityID:     "https://idp.example.com",
			ValidUntil:   &validUntil,
			SigningCerts: certificates,
			SingleSignOn: []samlmeta.Endpoint{{
				Binding:  "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect",
				Location: "https://idp.example.com/sso",
			}},
			SingleLogout: []samlmeta.Endpoint{{
				Binding:  "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect",
				Location: "https://idp.example.com/slo",
			}},
		}
	}

	first, err := store.Import(metadata(oldCertificate))
	if err != nil {
		t.Fatalf("first Import() error = %v", err)
	}
	if !first.Created || first.AddedCertificates != 1 {
		t.Fatalf("first import result = %#v", first)
	}

	clock = now.Add(time.Hour)
	second, err := store.Import(metadata(newCertificate))
	if err != nil {
		t.Fatalf("second Import() error = %v", err)
	}
	if second.Created || second.AddedCertificates != 1 || second.RetainedCertificates != 1 {
		t.Fatalf("second import result = %#v", second)
	}
	if !second.CertificateOverlap {
		t.Fatal("expected certificate overlap after adding the new certificate")
	}
	if second.Configuration.Status != "overlap" {
		t.Fatalf("status = %q, want overlap", second.Configuration.Status)
	}
	if !second.Configuration.Enabled {
		t.Fatal("configuration should remain enabled during certificate overlap")
	}

	for _, fingerprint := range []string{"old-certificate", "new-certificate"} {
		accepted, err := store.AcceptsCertificate("https://idp.example.com", fingerprint)
		if err != nil || !accepted {
			t.Fatalf("AcceptsCertificate(%q) = %v, %v", fingerprint, accepted, err)
		}
	}

	clock = oldCertificate.NotAfter.Add(time.Second)
	configurations, err := store.List()
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(configurations) != 1 {
		t.Fatalf("len(configurations) = %d", len(configurations))
	}
	configuration := configurations[0]
	if configuration.Status != "degraded" {
		t.Fatalf("status after old certificate expiry = %q", configuration.Status)
	}
	if !configuration.Enabled {
		t.Fatal("new certificate should keep the configuration enabled")
	}
	if configuration.ImpactScope.ExpiredCertificateIDs[0] != oldCertificate.FingerprintSHA256 {
		t.Fatalf("expired certificate impact = %#v", configuration.ImpactScope.ExpiredCertificateIDs)
	}
	if configuration.Certificates[0].Status != CertificateExpired || configuration.Certificates[0].Enabled {
		t.Fatalf("old certificate state = %#v", configuration.Certificates[0])
	}
	if configuration.Certificates[0].DisabledAt == nil ||
		!configuration.Certificates[0].DisabledAt.Equal(oldCertificate.NotAfter) {
		t.Fatalf("old certificate disabled_at = %v", configuration.Certificates[0].DisabledAt)
	}
	if accepted, _ := store.AcceptsCertificate("https://idp.example.com", "old-certificate"); accepted {
		t.Fatal("expired certificate must not be accepted")
	}
	if accepted, _ := store.AcceptsCertificate("https://idp.example.com", "new-certificate"); !accepted {
		t.Fatal("active new certificate must be accepted")
	}

	clock = newCertificate.NotAfter.Add(time.Second)
	configurations, err = store.List()
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	configuration = configurations[0]
	if configuration.Status != "unavailable" || configuration.Enabled {
		t.Fatalf("expired configuration = %#v", configuration)
	}
	if configuration.ImpactScope.Level != "full" {
		t.Fatalf("impact level = %q", configuration.ImpactScope.Level)
	}
	if len(configuration.ImpactScope.AffectedCapabilities) != 2 {
		t.Fatalf("affected capabilities = %#v", configuration.ImpactScope.AffectedCapabilities)
	}
	if len(configuration.ImpactScope.SingleSignOnEndpoints) != 1 {
		t.Fatalf("affected SSO endpoints = %#v", configuration.ImpactScope.SingleSignOnEndpoints)
	}
}

func TestStorePersistsExpiryState(t *testing.T) {
	now := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "state.json")
	store, err := NewStore(path, func() time.Time { return now })
	if err != nil {
		t.Fatalf("NewStore() error = %v", err)
	}
	metadata := &samlmeta.Metadata{
		EntityID: "https://persisted-idp.example.com",
		SigningCerts: []samlmeta.SigningCertificate{{
			FingerprintSHA256: "persisted-certificate",
			Subject:           "persisted-idp",
			NotBefore:         now.Add(-time.Hour),
			NotAfter:          now.Add(time.Hour),
		}},
		SingleSignOn: []samlmeta.Endpoint{{
			Binding:  "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
			Location: "https://persisted-idp.example.com/sso",
		}},
	}
	if _, err := store.Import(metadata); err != nil {
		t.Fatalf("Import() error = %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat() error = %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("state permissions = %o", info.Mode().Perm())
	}

	clock := now.Add(2 * time.Hour)
	reloaded, err := NewStore(path, func() time.Time { return clock })
	if err != nil {
		t.Fatalf("reload NewStore() error = %v", err)
	}
	configurations, err := reloaded.List()
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	configuration := configurations[0]
	if configuration.Enabled || configuration.Status != "unavailable" {
		t.Fatalf("reloaded configuration = %#v", configuration)
	}
	if configuration.Certificates[0].Status != CertificateExpired {
		t.Fatalf("reloaded certificate status = %q", configuration.Certificates[0].Status)
	}
}

func TestStaleMetadataIsReportedWithoutDisablingActiveCertificate(t *testing.T) {
	now := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	clock := now
	store, err := NewStore("", func() time.Time { return clock })
	if err != nil {
		t.Fatalf("NewStore() error = %v", err)
	}
	metadataValidUntil := now.Add(time.Hour)
	metadata := &samlmeta.Metadata{
		EntityID:   "https://stale-idp.example.com",
		ValidUntil: &metadataValidUntil,
		SigningCerts: []samlmeta.SigningCertificate{{
			FingerprintSHA256: "active-certificate",
			NotBefore:         now.Add(-time.Hour),
			NotAfter:          now.Add(24 * time.Hour),
		}},
		SingleSignOn: []samlmeta.Endpoint{{Location: "https://stale-idp.example.com/sso"}},
	}
	if _, err := store.Import(metadata); err != nil {
		t.Fatalf("Import() error = %v", err)
	}

	clock = now.Add(2 * time.Hour)
	configuration, err := store.Get("https://stale-idp.example.com")
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if configuration.Status != "stale" || !configuration.Enabled {
		t.Fatalf("stale metadata configuration = %#v", configuration)
	}
	if !configuration.MetadataExpired {
		t.Fatal("metadata_expired should be true")
	}
}
