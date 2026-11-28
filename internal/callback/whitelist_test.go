package callback

import "testing"

func testWhitelist(t *testing.T) *Whitelist {
	t.Helper()
	wl, err := LoadWhitelistFile("testdata/whitelist.json")
	if err != nil {
		t.Fatalf("load fixture whitelist: %v", err)
	}
	return wl
}

func TestWhitelistMatching(t *testing.T) {
	wl := testWhitelist(t)
	tests := []struct {
		host      string
		allow     bool
		matchedBy string
	}{
		{"sso.example.com", true, "sso.example.com"},
		{"SSO.Example.COM", true, "sso.example.com"},   // case-insensitive
		{"sso.example.com.", true, "sso.example.com"},  // trailing dot
		{"sub.sso.example.com", false, ""},             // exact mode: no subdomains
		{"apps.example.com", true, "apps.example.com"}, // subdomain mode covers apex
		{"crm.apps.example.com", true, "apps.example.com"},
		{"a.b.apps.example.com", true, "apps.example.com"}, // multi-level
		{"evilapps.example.com", false, ""},                // suffix is not a label boundary
		{"apps.example.com.evil.net", false, ""},
		{"localhost", true, "localhost"},
		{"127.0.0.1", false, ""},
	}
	for _, tc := range tests {
		t.Run(tc.host, func(t *testing.T) {
			entry := wl.Lookup(tc.host)
			if tc.allow && entry == nil {
				t.Fatalf("host %q should be allowed", tc.host)
			}
			if !tc.allow && entry != nil {
				t.Fatalf("host %q should be rejected, matched %+v", tc.host, entry)
			}
			if tc.allow && entry.Host != tc.matchedBy {
				t.Errorf("matched by %q, want %q", entry.Host, tc.matchedBy)
			}
		})
	}
}

func TestNewWhitelistValidation(t *testing.T) {
	if _, err := NewWhitelist(nil); err == nil {
		t.Error("empty whitelist should be rejected")
	}
	if _, err := NewWhitelist([]WhitelistEntry{{Host: "*.example.com", Mode: MatchExact}}); err == nil {
		t.Error("wildcard host should be rejected")
	}
	if _, err := NewWhitelist([]WhitelistEntry{{Host: "a.com", Mode: "glob"}}); err == nil {
		t.Error("unknown mode should be rejected")
	}
	if _, err := NewWhitelist([]WhitelistEntry{{Host: "a.com"}, {Host: "A.COM."}}); err == nil {
		t.Error("duplicate rule after normalization should be rejected")
	}
}
