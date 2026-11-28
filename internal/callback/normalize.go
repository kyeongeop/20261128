// Package callback implements OIDC redirect URI normalization, domain
// whitelist matching and the registration/update workflow for the
// enterprise identity management console.
package callback

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

// NormalizedURI is the canonical form of a redirect URI together with the
// differences observed between the raw administrator input and the
// normalized result.
type NormalizedURI struct {
	// Raw is the URI exactly as submitted by the administrator.
	Raw string `json:"raw"`
	// Canonical is the normalized URI that gets persisted.
	Canonical string `json:"canonical"`
	// Scheme is the lower-cased URI scheme.
	Scheme string `json:"scheme"`
	// Host is the normalized host (lower-cased, no trailing dot,
	// default port stripped).
	Host string `json:"host"`
	// Port is the explicit non-default port, empty otherwise.
	Port string `json:"port,omitempty"`
	// Diffs describes every normalization step that changed the input,
	// e.g. "host case: Example.COM -> example.com".
	Diffs []string `json:"diffs,omitempty"`
}

// defaultPorts maps schemes to their well-known ports.
var defaultPorts = map[string]string{
	"http":  "80",
	"https": "443",
}

// NormalizeURI parses raw and returns its canonical form. It rejects URIs
// that are unusable as OIDC redirect targets: missing scheme/host, userinfo,
// wildcards and non http(s) schemes. Fragments are dropped with a recorded
// diff because the OIDC core spec forbids them on redirect URIs.
func NormalizeURI(raw string) (*NormalizedURI, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("redirect URI must not be empty")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("redirect URI is not a valid URI: %w", err)
	}
	if !u.IsAbs() {
		return nil, fmt.Errorf("redirect URI %q must be absolute (scheme required)", trimmed)
	}

	res := &NormalizedURI{Raw: raw}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("scheme %q is not allowed: only http and https redirect URIs are supported", u.Scheme)
	}
	res.Scheme = scheme

	if u.User != nil {
		return nil, fmt.Errorf("redirect URI must not contain userinfo")
	}
	if u.Fragment != "" || u.RawFragment != "" {
		res.Diffs = append(res.Diffs, "fragment dropped")
	}
	u.Fragment = ""
	u.RawFragment = ""

	host := u.Hostname()
	port := u.Port()
	if port != "" && !isNumericPort(port) {
		return nil, fmt.Errorf("invalid port %q in redirect URI", port)
	}
	normHost := normalizeHost(host)
	if normHost == "" {
		return nil, fmt.Errorf("redirect URI must contain a host")
	}
	if strings.ContainsAny(normHost, "*%") {
		return nil, fmt.Errorf("redirect URI host %q must not contain wildcards", normHost)
	}
	if normHost != host {
		res.Diffs = append(res.Diffs, fmt.Sprintf("host case/trailing dot: %s -> %s", host, normHost))
	}
	res.Host = normHost

	if port != "" {
		if def, ok := defaultPorts[scheme]; ok && port == def {
			res.Diffs = append(res.Diffs, fmt.Sprintf("default port :%s dropped", port))
		} else {
			res.Port = port
		}
	}

	u.Scheme = scheme
	if res.Port != "" {
		u.Host = net.JoinHostPort(normHost, res.Port)
	} else {
		u.Host = normHost
	}

	cleanPath := normalizePath(u)
	if cleanPath != u.Path {
		res.Diffs = append(res.Diffs, fmt.Sprintf("path normalized: %s -> %s", u.Path, cleanPath))
	}
	u.Path = cleanPath
	u.RawPath = ""
	u.OmitHost = false

	res.Canonical = u.String()
	if res.Canonical != trimmed && len(res.Diffs) == 0 {
		res.Diffs = append(res.Diffs, fmt.Sprintf("uri rewritten: %s -> %s", trimmed, res.Canonical))
	}
	return res, nil
}

func isNumericPort(p string) bool {
	if len(p) == 0 || len(p) > 5 {
		return false
	}
	for _, r := range p {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// normalizeHost lower-cases the host and strips a single trailing dot.
func normalizeHost(host string) string {
	host = strings.TrimSpace(host)
	host = strings.TrimSuffix(host, ".")
	return strings.ToLower(host)
}

// normalizePath collapses empty, "." and ".." segments. Empty paths stay
// empty; a trailing slash is preserved.
func normalizePath(u *url.URL) string {
	p := u.Path
	if p == "" {
		return ""
	}
	trailing := strings.HasSuffix(p, "/")
	segs := strings.Split(p, "/")
	out := segs[:0]
	for _, s := range segs {
		switch s {
		case "", ".":
		case "..":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
		default:
			out = append(out, s)
		}
	}
	clean := "/" + strings.Join(out, "/")
	if trailing && clean != "/" {
		clean += "/"
	}
	return clean
}
