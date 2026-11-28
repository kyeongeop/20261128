// Package router implements SNI-based certificate routing for a TLS
// gateway that hosts multiple domains behind a single listener.
//
// Selection priority:
//  1. exact domain match
//  2. wildcard match (longest suffix wins)
//  3. default certificate
//
// For an unknown SNI the router either rejects the handshake or falls
// back to the default certificate, depending on the configured policy.
package router

import (
	"crypto/tls"
	"log/slog"
	"strings"
	"sync/atomic"
)

// UnknownPolicy decides what happens when the client SNI matches no
// configured route.
type UnknownPolicy string

const (
	// PolicyReject aborts the TLS handshake for unknown SNI names.
	PolicyReject UnknownPolicy = "reject"
	// PolicyDefault serves the default certificate for unknown SNI names.
	PolicyDefault UnknownPolicy = "default"
)

// Decision describes the outcome of a single SNI selection.
type Decision struct {
	ServerName string
	Matched    string // the rule that matched: exact domain, wildcard, or ""
	Reason     string // "exact", "wildcard", "default", "unknown-reject"
	Rejected   bool
}

// route is one configured certificate with its domain patterns.
type route struct {
	exact     map[string]struct{}
	wildcards []string // suffixes like ".example.com" from "*.example.com"
	cert      *tls.Certificate
}

// snapshot is an immutable routing table. Reload swaps the whole
// snapshot atomically, so in-flight handshakes keep the table that was
// current when they started.
type snapshot struct {
	routes  []route
	defCert *tls.Certificate
	policy  UnknownPolicy
}

// Router selects certificates per TLS handshake.
type Router struct {
	logger *slog.Logger
	cur    atomic.Pointer[snapshot]
}

// NewRouter creates an empty router. Load or Apply must be called
// before serving.
func NewRouter(logger *slog.Logger) *Router {
	if logger == nil {
		logger = slog.Default()
	}
	return &Router{logger: logger}
}

// apply swaps in a new immutable snapshot.
func (r *Router) apply(s *snapshot) {
	r.cur.Store(s)
}

// selectRoute resolves serverName against the given snapshot.
func (s *snapshot) selectRoute(serverName string) (*tls.Certificate, Decision) {
	name := strings.ToLower(strings.TrimSuffix(serverName, "."))
	dec := Decision{ServerName: serverName}

	if name != "" {
		for _, rt := range s.routes {
			if _, ok := rt.exact[name]; ok {
				dec.Matched, dec.Reason = name, "exact"
				return rt.cert, dec
			}
		}
		best := ""
		var bestCert *tls.Certificate
		for _, rt := range s.routes {
			for _, suffix := range rt.wildcards {
				if !strings.HasSuffix(name, suffix) || len(name) <= len(suffix) {
					continue
				}
				// Wildcards cover exactly one label: the prefix before
				// the suffix must not contain another dot.
				if strings.Contains(name[:len(name)-len(suffix)], ".") {
					continue
				}
				if len(suffix) > len(best) {
					best, bestCert = suffix, rt.cert
				}
			}
		}
		if bestCert != nil {
			dec.Matched, dec.Reason = "*"+best, "wildcard"
			return bestCert, dec
		}
	}

	if s.policy == PolicyReject && name != "" {
		dec.Reason, dec.Rejected = "unknown-reject", true
		return nil, dec
	}
	dec.Reason = "default"
	return s.defCert, dec
}

// GetCertificate implements tls.Config.GetCertificate. Each handshake
// reads the snapshot current at that moment; connections established
// earlier keep the certificate chosen for them.
func (r *Router) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	snap := r.cur.Load()
	if snap == nil {
		r.logger.Debug("sni select: no config loaded",
			"server_name", hello.ServerName, "decision", "reject")
		return nil, errNoConfig
	}
	cert, dec := snap.selectRoute(hello.ServerName)
	attrs := []any{
		"server_name", dec.ServerName,
		"reason", dec.Reason,
		"matched", dec.Matched,
	}
	if cert != nil {
		attrs = append(attrs, "cert_leaf", leafName(cert))
	}
	if dec.Rejected || cert == nil {
		r.logger.Debug("sni select: handshake rejected", attrs...)
		return nil, errUnknownSNI
	}
	r.logger.Debug("sni select: certificate chosen", attrs...)
	return cert, nil
}

// leafName returns a short identifier of the certificate for logging.
func leafName(cert *tls.Certificate) string {
	if cert.Leaf != nil {
		return cert.Leaf.Subject.CommonName
	}
	if leaf, err := parseLeaf(cert); err == nil {
		return leaf.Subject.CommonName
	}
	return "<unknown>"
}
