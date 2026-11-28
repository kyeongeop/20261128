package callback

import (
	"strings"
	"testing"
)

func TestNormalizeURI(t *testing.T) {
	tests := []struct {
		name        string
		raw         string
		want        string
		wantHost    string
		wantDiffs   []string
		wantErrPart string
	}{
		{
			name:     "already canonical",
			raw:      "https://sso.example.com/callback",
			want:     "https://sso.example.com/callback",
			wantHost: "sso.example.com",
		},
		{
			name:      "uppercase scheme and host",
			raw:       "HTTPS://SSO.Example.COM/callback",
			want:      "https://sso.example.com/callback",
			wantHost:  "sso.example.com",
			wantDiffs: []string{"host case"},
		},
		{
			name:      "default port dropped",
			raw:       "https://sso.example.com:443/callback",
			want:      "https://sso.example.com/callback",
			wantHost:  "sso.example.com",
			wantDiffs: []string{"default port"},
		},
		{
			name:     "non-default port kept",
			raw:      "http://localhost:8080/cb",
			want:     "http://localhost:8080/cb",
			wantHost: "localhost",
		},
		{
			name:      "trailing dot host",
			raw:       "https://sso.example.com./callback",
			want:      "https://sso.example.com/callback",
			wantHost:  "sso.example.com",
			wantDiffs: []string{"trailing dot"},
		},
		{
			name:      "fragment dropped",
			raw:       "https://sso.example.com/callback#frag",
			want:      "https://sso.example.com/callback",
			wantDiffs: []string{"fragment dropped"},
		},
		{
			name:      "dot segments collapsed",
			raw:       "https://sso.example.com/a/../callback",
			want:      "https://sso.example.com/callback",
			wantDiffs: []string{"path normalized"},
		},
		{
			name:        "empty rejected",
			raw:         "  ",
			wantErrPart: "must not be empty",
		},
		{
			name:        "relative rejected",
			raw:         "/callback",
			wantErrPart: "must be absolute",
		},
		{
			name:        "non-http scheme rejected",
			raw:         "ftp://sso.example.com/cb",
			wantErrPart: "not allowed",
		},
		{
			name:        "userinfo rejected",
			raw:         "https://user@sso.example.com/cb",
			wantErrPart: "userinfo",
		},
		{
			name:        "wildcard host rejected",
			raw:         "https://*.example.com/cb",
			wantErrPart: "wildcards",
		},
		{
			name:        "missing host rejected",
			raw:         "https:///cb",
			wantErrPart: "must contain a host",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NormalizeURI(tc.raw)
			if tc.wantErrPart != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErrPart) {
					t.Fatalf("expected error containing %q, got %v", tc.wantErrPart, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("NormalizeURI(%q) error: %v", tc.raw, err)
			}
			if got.Canonical != tc.want {
				t.Errorf("canonical = %q, want %q", got.Canonical, tc.want)
			}
			if tc.wantHost != "" && got.Host != tc.wantHost {
				t.Errorf("host = %q, want %q", got.Host, tc.wantHost)
			}
			for _, frag := range tc.wantDiffs {
				found := false
				for _, d := range got.Diffs {
					if strings.Contains(d, frag) {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("expected diff containing %q, got %v", frag, got.Diffs)
				}
			}
		})
	}
}
