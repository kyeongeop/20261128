package nodeagent_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/kyeongeop/20261128/certver"
	"github.com/kyeongeop/20261128/controlplane"
	"github.com/kyeongeop/20261128/internal/certtest"
	"github.com/kyeongeop/20261128/nodeagent"
)

func TestAgentReportsAndRestoresArchivedVersion(t *testing.T) {
	now := time.Now().UTC()
	ca, err := certtest.NewCA("node-agent-test-ca", now)
	if err != nil {
		t.Fatal(err)
	}
	v1Cert, v1Key, err := ca.Issue(1, []string{"gateway.local"}, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	v2Cert, v2Key, err := ca.Issue(2, []string{"gateway.local"}, now.Add(-time.Minute), now.Add(time.Hour))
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

	cp := controlplane.New(controlplane.Options{StaleAfter: time.Minute})
	controlServer := httptest.NewServer(controlplane.NewHandler(cp, nil))
	defer controlServer.Close()

	manager, err := certver.OpenManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Activate(v1Cert, v1Key, now); err != nil {
		t.Fatal(err)
	}
	agent, err := nodeagent.New("node-a", manager)
	if err != nil {
		t.Fatal(err)
	}
	agent.ControlPlaneURL = controlServer.URL
	adminURL, err := agent.Start("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = agent.Shutdown(context.Background())
	}()
	if err := agent.Report(context.Background()); err != nil {
		t.Fatal(err)
	}
	if inv := cp.Inventory(); !inv.Consistent || inv.Version != v1.Version {
		t.Fatalf("unexpected initial inventory: %+v", inv)
	}

	post(t, adminURL+"/v1/certificates", map[string]string{
		"cert_pem": string(v2Cert),
		"key_pem":  string(v2Key),
	})
	if inv := cp.Inventory(); inv.Version != v2.Version {
		t.Fatalf("inventory version=%s, want %s", inv.Version, v2.Version)
	}

	post(t, adminURL+"/v1/activate", map[string]string{"version": v1.Version})
	if inv := cp.Inventory(); inv.Version != v1.Version {
		t.Fatalf("restored inventory version=%s, want %s", inv.Version, v1.Version)
	}
}

func post(t *testing.T, endpoint string, value any) {
	t.Helper()
	body, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Post(endpoint, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		t.Fatalf("POST %s: %s", endpoint, resp.Status)
	}
}
