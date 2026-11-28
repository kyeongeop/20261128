package callback

import (
	"fmt"
	"strings"
)

// MatchMode selects how a whitelist entry is compared against a redirect
// URI host.
type MatchMode string

const (
	// MatchExact requires the redirect host to equal the entry host.
	MatchExact MatchMode = "exact"
	// MatchSubdomain allows the entry host itself and any of its
	// subdomains (one or more labels deep).
	MatchSubdomain MatchMode = "subdomain"
)

// WhitelistEntry is one allowed domain rule.
type WhitelistEntry struct {
	// Host is the normalized (lower-case, no trailing dot) domain.
	Host string `json:"host"`
	// Mode is "exact" or "subdomain"; empty defaults to exact.
	Mode MatchMode `json:"mode,omitempty"`
	// Note is an optional human-readable justification.
	Note string `json:"note,omitempty"`
}

// Whitelist is an ordered set of domain rules.
type Whitelist struct {
	entries []WhitelistEntry
}

// NewWhitelist validates and normalizes the given entries.
func NewWhitelist(entries []WhitelistEntry) (*Whitelist, error) {
	if len(entries) == 0 {
		return nil, fmt.Errorf("whitelist must contain at least one entry")
	}
	norm := make([]WhitelistEntry, 0, len(entries))
	seen := make(map[string]struct{}, len(entries))
	for i, e := range entries {
		host := normalizeHost(e.Host)
		if host == "" {
			return nil, fmt.Errorf("whitelist entry %d: host must not be empty", i)
		}
		if strings.ContainsAny(host, "*%") {
			return nil, fmt.Errorf("whitelist entry %d: host %q must not contain wildcards; use mode %q instead", i, e.Host, MatchSubdomain)
		}
		mode := e.Mode
		if mode == "" {
			mode = MatchExact
		}
		if mode != MatchExact && mode != MatchSubdomain {
			return nil, fmt.Errorf("whitelist entry %d: unknown mode %q", i, e.Mode)
		}
		key := string(mode) + "|" + host
		if _, dup := seen[key]; dup {
			return nil, fmt.Errorf("whitelist entry %d: duplicate rule %s (%s)", i, host, mode)
		}
		seen[key] = struct{}{}
		norm = append(norm, WhitelistEntry{Host: host, Mode: mode, Note: e.Note})
	}
	return &Whitelist{entries: norm}, nil
}

// Entries returns a copy of the normalized rules.
func (w *Whitelist) Entries() []WhitelistEntry {
	out := make([]WhitelistEntry, len(w.entries))
	copy(out, w.entries)
	return out
}

// Lookup returns the entry that authorizes host, or nil. The host is
// normalized before matching. Exact rules take precedence over subdomain
// rules so that a more specific rule is always reported.
func (w *Whitelist) Lookup(host string) *WhitelistEntry {
	host = normalizeHost(host)
	if host == "" {
		return nil
	}
	var sub *WhitelistEntry
	for i := range w.entries {
		e := &w.entries[i]
		switch e.Mode {
		case MatchExact:
			if host == e.Host {
				return e
			}
		case MatchSubdomain:
			if host == e.Host || strings.HasSuffix(host, "."+e.Host) {
				if sub == nil || len(e.Host) > len(sub.Host) {
					sub = e
				}
			}
		}
	}
	return sub
}

// Allow reports whether host is authorized by any rule.
func (w *Whitelist) Allow(host string) bool {
	return w.Lookup(host) != nil
}
