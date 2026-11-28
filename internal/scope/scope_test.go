package scope

import "testing"

func TestPrefixMatches(t *testing.T) {
	cases := []struct {
		prefix    string
		namespace string
		want      bool
	}{
		{"acme/team-a", "acme/team-a", true},
		{"acme/team-a", "acme/team-a/web", true},
		{"acme/team-a", "acme/team-ab", false},
		{"acme/team-a", "acme/team-b", false},
		{"acme/team-a", "acme", false},
		{"acme", "acme/team-a", true},
	}
	for _, tc := range cases {
		if got := PrefixMatches(tc.prefix, tc.namespace); got != tc.want {
			t.Errorf("PrefixMatches(%q,%q)=%v want %v", tc.prefix, tc.namespace, got, tc.want)
		}
	}
}

func TestValidateNamespace(t *testing.T) {
	valid := []string{"acme", "acme/team-a", "a/b/c", "team1.web", "x.y_z-1"}
	for _, namespace := range valid {
		if err := ValidateNamespace(namespace); err != nil {
			t.Errorf("ValidateNamespace(%q) unexpected error: %v", namespace, err)
		}
	}
	invalid := []string{"", "/acme", "acme/", "acme//b", "..", "../acme", "acme/..", ".hidden", "acme/UP"}
	for _, namespace := range invalid {
		if err := ValidateNamespace(namespace); err == nil {
			t.Errorf("ValidateNamespace(%q) expected error", namespace)
		}
	}
}

func TestPurposeActions(t *testing.T) {
	cases := map[string][]string{
		PurposeReadonly: {ActionRead},
		PurposePublish:  {ActionRead, ActionPublish},
		PurposeRevoke:   {ActionRead, ActionRevoke},
	}
	for purpose, want := range cases {
		got, err := PurposeActions(purpose)
		if err != nil {
			t.Fatalf("PurposeActions(%q): %v", purpose, err)
		}
		if len(got) != len(want) {
			t.Fatalf("%s: got %v want %v", purpose, got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("%s: got %v want %v", purpose, got, want)
			}
		}
	}
	if _, err := PurposeActions("bogus"); err == nil {
		t.Fatal("expected error for bogus purpose")
	}
}

func TestPatternMatches(t *testing.T) {
	cases := []struct {
		pattern   string
		namespace string
		name      string
		want      bool
	}{
		{"", "acme", "anything", true},
		{"lib-*", "acme", "lib-foo", true},
		{"lib-*", "acme", "app-foo", false},
		{"acme/lib-*", "acme", "lib-foo", true},
		{"acme/lib-*", "other", "lib-foo", false},
		{"??b", "acme", "aab", true},
	}
	for _, tc := range cases {
		got, err := PatternMatches(tc.pattern, tc.namespace, tc.name)
		if err != nil {
			t.Fatalf("PatternMatches: %v", err)
		}
		if got != tc.want {
			t.Errorf("PatternMatches(%q,%q,%q)=%v want %v", tc.pattern, tc.namespace, tc.name, got, tc.want)
		}
	}
	if err := ValidatePattern("[invalid"); err == nil {
		t.Fatal("expected invalid pattern error")
	}
}
