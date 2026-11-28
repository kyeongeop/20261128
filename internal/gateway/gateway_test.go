package gateway

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"localtls/gateway/internal/certstore"
	"localtls/gateway/internal/config"
	"localtls/gateway/internal/testcert"
)

type testEnv struct {
	cfg    *config.Config
	ca     *testcert.CA
	now    time.Time
	dir    string
	domain string
}

func setupEnv(t *testing.T) testEnv {
	t.Helper()
	now := time.Now()
	ca, err := testcert.NewCA(now)
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	dir := t.TempDir()
	certDir := filepath.Join(dir, "certs")

	leaf, err := ca.IssueLeaf([]string{"svc.example"}, now.Add(-time.Hour),
		now.Add(15*24*time.Hour), true)
	if err != nil {
		t.Fatalf("IssueLeaf: %v", err)
	}
	if err := testcert.WritePair(certDir, "svc.crt", "svc.key", leaf.CertPEM, leaf.KeyPEM); err != nil {
		t.Fatalf("WritePair: %v", err)
	}

	cfg := &config.Config{
		Listen:    "127.0.0.1:0",
		CertRoots: []string{certDir},
		Hosts: []config.Host{{
			Domain:   "svc.example",
			CertFile: filepath.Join(certDir, "svc.crt"),
			KeyFile:  filepath.Join(certDir, "svc.key"),
		}},
	}
	return testEnv{cfg: cfg, ca: ca, now: now, dir: dir, domain: "svc.example"}
}

func TestInventoryPageActiveThenStaleThenReload(t *testing.T) {
	env := setupEnv(t)
	gw, err := New(env.cfg, nil)
	if err != nil {
		t.Fatalf("New gateway: %v", err)
	}
	server := httptest.NewServer(gw.Handler())
	defer server.Close()

	// Initially the served fingerprint matches the disk file: active.
	body := getJSON(t, server.URL+"/api/certificates/")
	entries := decodeEntries(t, body)
	if len(entries) != 1 || entries[0].UsageStatus != certstore.UsageActive {
		t.Fatalf("initial status = %+v", entries)
	}

	// Replace the certificate file without reloading.
	rotated, err := env.ca.IssueLeaf([]string{env.domain}, env.now.Add(-time.Hour),
		env.now.Add(120*24*time.Hour), true)
	if err != nil {
		t.Fatalf("IssueLeaf rotated: %v", err)
	}
	if err := os.WriteFile(env.cfg.Hosts[0].CertFile, rotated.CertPEM, 0o644); err != nil {
		t.Fatalf("overwrite cert: %v", err)
	}
	if err := os.WriteFile(env.cfg.Hosts[0].KeyFile, rotated.KeyPEM, 0o600); err != nil {
		t.Fatalf("overwrite key: %v", err)
	}

	body = getJSON(t, server.URL+"/api/certificates/")
	entries = decodeEntries(t, body)
	if len(entries) != 1 || entries[0].UsageStatus != certstore.UsageStale {
		t.Fatalf("after replace status = %+v, want stale-not-reloaded", entries)
	}

	// The HTML page must surface the inconsistency in Chinese.
	page := getText(t, server.URL+"/certificates/")
	if !strings.Contains(page, "文件已替换但网关未重载") {
		t.Fatalf("inventory page should flag the stale certificate, got: %s", page)
	}

	// Reload makes the gateway serve the new leaf; status returns to active.
	postReload(t, server.URL+"/certificates/reload")
	body = getJSON(t, server.URL+"/api/certificates/")
	entries = decodeEntries(t, body)
	if entries[0].UsageStatus != certstore.UsageActive {
		t.Fatalf("after reload status = %s, want active", entries[0].UsageStatus)
	}
}

func TestInventoryFilterByExpiringBefore(t *testing.T) {
	env := setupEnv(t)
	gw, err := New(env.cfg, nil)
	if err != nil {
		t.Fatalf("New gateway: %v", err)
	}
	server := httptest.NewServer(gw.Handler())
	defer server.Close()

	// Leaf expires in 15 days; a 10-day window must exclude it.
	body := getJSON(t, server.URL+"/api/certificates/?expiringWithinDays=10")
	if len(decodeEntries(t, body)) != 0 {
		t.Fatalf("10-day window must not include a 15-day certificate")
	}
	body = getJSON(t, server.URL+"/api/certificates/?expiringWithinDays=30")
	if len(decodeEntries(t, body)) != 1 {
		t.Fatalf("30-day window must include the 15-day certificate")
	}

	// Bad date format returns a 400.
	resp, err := http.Get(server.URL + "/api/certificates/?expiringBefore=" +
		url.QueryEscape("2026/12/31"))
	if err != nil {
		t.Fatalf("GET bad filter: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad date status = %d, want 400", resp.StatusCode)
	}
}

func TestTLSHandshakeServesConfiguredLeaf(t *testing.T) {
	env := setupEnv(t)
	gw, err := New(env.cfg, nil)
	if err != nil {
		t.Fatalf("New gateway: %v", err)
	}

	listener, err := tls.Listen("tcp", "127.0.0.1:0", gw.TLSConfig())
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer listener.Close()
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr == nil {
			// 保持连接直到客户端完成握手，测试结束时由 defer 关闭。
			go func() {
				buf := make([]byte, 1)
				_, _ = conn.Read(buf)
				_ = conn.Close()
			}()
		}
	}()

	roots := x509.NewCertPool()
	roots.AddCert(env.ca.Root)
	dialer := &tls.Dialer{
		Config: &tls.Config{
			ServerName: "svc.example",
			RootCAs:    roots,
			MinVersion: tls.VersionTLS12,
		},
	}
	conn, err := dialer.Dial("tcp", listener.Addr().(*net.TCPAddr).String())
	if err != nil {
		t.Fatalf("TLS dial: %v", err)
	}
	defer conn.Close()
	if err := conn.(*tls.Conn).Handshake(); err != nil {
		t.Fatalf("TLS handshake: %v", err)
	}

	state := conn.(*tls.Conn).ConnectionState()
	if len(state.PeerCertificates) == 0 ||
		state.PeerCertificates[0].DNSNames[0] != "svc.example" {
		t.Fatalf("handshake did not serve the configured leaf")
	}
}

func getJSON(t *testing.T, target string) map[string]any {
	t.Helper()
	resp, err := http.Get(target)
	if err != nil {
		t.Fatalf("GET %s: %v", target, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s status = %d", target, resp.StatusCode)
	}
	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode JSON: %v", err)
	}
	return body
}

func decodeEntries(t *testing.T, body map[string]any) []certstore.Entry {
	t.Helper()
	raw, err := json.Marshal(body["entries"])
	if err != nil {
		t.Fatalf("re-marshal entries: %v", err)
	}
	var entries []certstore.Entry
	if err := json.Unmarshal(raw, &entries); err != nil {
		t.Fatalf("decode entries: %v", err)
	}
	return entries
}

func getText(t *testing.T, target string) string {
	t.Helper()
	resp, err := http.Get(target)
	if err != nil {
		t.Fatalf("GET %s: %v", target, err)
	}
	defer resp.Body.Close()
	buf := make([]byte, 1<<20)
	n, _ := resp.Body.Read(buf)
	return string(buf[:n])
}

func postReload(t *testing.T, target string) {
	t.Helper()
	client := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Post(target, "application/json", nil)
	if err != nil {
		t.Fatalf("POST reload: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("reload status = %d, want 303", resp.StatusCode)
	}
}
