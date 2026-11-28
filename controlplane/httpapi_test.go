package controlplane_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/kyeongeop/20261128/controlplane"
)

func TestControlPlaneHTTPLifecycle(t *testing.T) {
	clock := &fakeClock{now: time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)}
	cp := newTestCP(clock, time.Minute)
	server := httptest.NewServer(controlplane.NewHandler(cp, nil))
	defer server.Close()

	postJSON(t, server.URL+"/v1/nodes", map[string]string{"id": "node-a", "admin_url": "http://127.0.0.1:9101"})
	postJSONStatus(t, server.URL+"/v1/nodes/node-a/reports", controlplane.Report{
		NodeID:      "node-a",
		Version:     "v1",
		LeafDigest:  "leaf-v1",
		ChainDigest: "chain-v1",
		NotBefore:   clock.Now().Add(-time.Hour),
		NotAfter:    clock.Now().Add(time.Hour),
		EffectiveAt: clock.Now(),
		ReportedAt:  clock.Now(),
	}, http.StatusAccepted)

	var inventory controlplane.Inventory
	getJSON(t, server.URL+"/v1/inventory", &inventory)
	if !inventory.Consistent || inventory.Version != "v1" || len(inventory.Nodes) != 1 {
		t.Fatalf("unexpected HTTP inventory: %+v", inventory)
	}

	var rollout controlplane.Rollout
	postJSONDecode(t, server.URL+"/v1/rollouts", map[string]string{"target_version": "v2"}, &rollout)
	if rollout.FullyEffective || rollout.State != controlplane.RolloutPropagating {
		t.Fatalf("unexpected new rollout: %+v", rollout)
	}
	clock.Add(time.Second)
	postJSONStatus(t, server.URL+"/v1/nodes/node-a/reports", controlplane.Report{
		NodeID:      "node-a",
		Version:     "v2",
		LeafDigest:  "leaf-v2",
		ChainDigest: "chain-v2",
		NotBefore:   clock.Now().Add(-time.Hour),
		NotAfter:    clock.Now().Add(time.Hour),
		EffectiveAt: clock.Now(),
		ReportedAt:  clock.Now(),
	}, http.StatusAccepted)
	getJSON(t, server.URL+"/v1/rollouts/"+rollout.ID, &rollout)
	if !rollout.FullyEffective {
		t.Fatalf("rollout did not become effective: %+v", rollout)
	}

	postJSONDecode(t, server.URL+"/v1/rollouts/"+rollout.ID+"/rollback", map[string]string{}, &rollout)
	if rollout.State != controlplane.RolloutRollingBack || rollout.Nodes[0].TargetVersion != "v1" {
		t.Fatalf("unexpected rollback plan: %+v", rollout)
	}
	clock.Add(time.Second)
	postJSONStatus(t, server.URL+"/v1/nodes/node-a/reports", controlplane.Report{
		NodeID:      "node-a",
		Version:     "v1",
		LeafDigest:  "leaf-v1",
		ChainDigest: "chain-v1",
		NotBefore:   clock.Now().Add(-time.Hour),
		NotAfter:    clock.Now().Add(time.Hour),
		EffectiveAt: clock.Now(),
		ReportedAt:  clock.Now(),
	}, http.StatusAccepted)
	getJSON(t, server.URL+"/v1/rollouts/"+rollout.ID, &rollout)
	if rollout.State != controlplane.RolloutRolledBack {
		t.Fatalf("unexpected rolled back state: %+v", rollout)
	}
}

func postJSON(t *testing.T, endpoint string, value any) {
	t.Helper()
	postJSONStatus(t, endpoint, value, http.StatusCreated)
}

func postJSONDecode(t *testing.T, endpoint string, value, target any) {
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
		data, _ := io.ReadAll(resp.Body)
		t.Fatalf("POST %s: %s: %s", endpoint, resp.Status, data)
	}
	if err := json.NewDecoder(resp.Body).Decode(target); err != nil {
		t.Fatal(err)
	}
}

func postJSONStatus(t *testing.T, endpoint string, value any, wantStatus int) {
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
	if resp.StatusCode != wantStatus {
		data, _ := io.ReadAll(resp.Body)
		t.Fatalf("POST %s: status=%s, want %d: %s", endpoint, resp.Status, wantStatus, data)
	}
}

func getJSON(t *testing.T, endpoint string, target any) {
	t.Helper()
	resp, err := http.Get(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		data, _ := io.ReadAll(resp.Body)
		t.Fatalf("GET %s: status=%s: %s", endpoint, resp.Status, data)
	}
	if err := json.NewDecoder(resp.Body).Decode(target); err != nil {
		t.Fatal(err)
	}
}
