package tlsgateway_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/kyeongeop/20261128/certver"
	"github.com/kyeongeop/20261128/internal/certtest"
	"github.com/kyeongeop/20261128/tlsgateway"
)

func TestGatewayServesRotatedCertificate(t *testing.T) {
	now := time.Now().UTC()
	ca, err := certtest.NewCA("gateway-test-ca", now)
	if err != nil {
		t.Fatal(err)
	}
	v1Cert, v1Key, err := ca.Issue(1, []string{"gateway.local", "127.0.0.1"}, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	v2Cert, v2Key, err := ca.Issue(2, []string{"gateway.local", "127.0.0.1"}, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	v1, err := certver.Parse(v1Cert, v1Key, now)
	if err != nil {
		t.Fatal(err)
	}
	v2, err := certver.Parse(v2Cert, v2Key, now)
	if err != nil {
		t.Fatal(err)
	}

	manager, err := certver.OpenManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Activate(v1Cert, v1Key, now); err != nil {
		t.Fatal(err)
	}
	gateway, err := tlsgateway.New(manager, tlsgateway.Handler(manager))
	if err != nil {
		t.Fatal(err)
	}
	if err := gateway.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = gateway.Shutdown(context.Background())
	}()

	roots := x509.NewCertPool()
	roots.AddCert(ca.Certificate)
	client := &http.Client{Transport: &http.Transport{
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		DisableKeepAlives: true,
	}}
	if got := fetchSnapshot(t, client, gateway.Address()); got.Version != v1.Version {
		t.Fatalf("initial version=%s, want %s", got.Version, v1.Version)
	}

	if _, err := manager.Activate(v2Cert, v2Key, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if got := fetchSnapshot(t, client, gateway.Address()); got.Version != v2.Version {
		t.Fatalf("rotated version=%s, want %s", got.Version, v2.Version)
	}
}

func fetchSnapshot(t *testing.T, client *http.Client, address string) certver.Snapshot {
	t.Helper()
	resp, err := client.Get("https://" + address + "/certificate")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%s", resp.Status)
	}
	var snapshot certver.Snapshot
	if err := json.NewDecoder(resp.Body).Decode(&snapshot); err != nil {
		t.Fatal(err)
	}
	return snapshot
}
