package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/kyeongeop/20261128/certver"
	"github.com/kyeongeop/20261128/controlplane"
	"github.com/kyeongeop/20261128/internal/certtest"
	"github.com/kyeongeop/20261128/nodeagent"
	"github.com/kyeongeop/20261128/tlsgateway"
)

type demoNode struct {
	id      string
	admin   string
	agent   *nodeagent.Agent
	gateway *tlsgateway.Server
}

func runDemo(ctx context.Context, out io.Writer) error {
	now := time.Now().UTC()
	root, err := os.MkdirTemp("", "tls-gateway-demo-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(root)

	ca, err := certtest.NewCA("local-gateway-demo-ca", now)
	if err != nil {
		return err
	}
	v1Cert, v1Key, err := ca.Issue(100, []string{"gateway.local", "127.0.0.1"}, now.Add(-time.Minute), now.Add(24*time.Hour))
	if err != nil {
		return err
	}
	v1, err := certver.Parse(v1Cert, v1Key, now)
	if err != nil {
		return err
	}

	cp := controlplane.New(controlplane.Options{StaleAfter: 2 * time.Minute})
	controlURL, stopControl, err := startHTTP(controlplane.NewHandler(cp, &controlplane.HTTPCommander{}))
	if err != nil {
		return err
	}
	defer stopControl()

	nodes := make([]demoNode, 0, 3)
	for i := 1; i <= 3; i++ {
		node, startErr := startDemoNode(ctx, cp, controlURL, root, i, v1Cert, v1Key, v1)
		if startErr != nil {
			return startErr
		}
		nodes = append(nodes, node)
		defer node.gateway.Shutdown(context.Background())
		defer node.agent.Shutdown(context.Background())
	}

	if err := waitFor(3*time.Second, func() bool {
		return cp.Inventory().Consistent
	}); err != nil {
		return fmt.Errorf("initial inventory did not converge: %w", err)
	}
	fmt.Fprintln(out, "== initial inventory ==")
	printInventory(out, cp.Inventory())

	v2Cert, v2Key, err := ca.Issue(200, []string{"gateway.local", "127.0.0.1"}, now.Add(-time.Minute), now.Add(24*time.Hour))
	if err != nil {
		return err
	}
	v2, err := certver.Parse(v2Cert, v2Key, now)
	if err != nil {
		return err
	}
	rollout, err := cp.BeginRollout(v2.Version)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "\n== rollout %s ==\ntarget=%s leaf=%s\n", rollout.ID, v2.Version, v2.LeafDigest)
	printRollout(out, rollout)
	if rollout.FullyEffective {
		return fmt.Errorf("rollout became fully effective before propagation")
	}

	for _, node := range nodes[:2] {
		if err := uploadCertificate(ctx, node.admin, v2Cert, v2Key); err != nil {
			return fmt.Errorf("update %s: %w", node.id, err)
		}
	}
	rollout, err = cp.Rollout(rollout.ID)
	if err != nil {
		return err
	}
	fmt.Fprintln(out, "\n== after 2/3 nodes updated ==")
	printRollout(out, rollout)
	if rollout.FullyEffective || rollout.State != controlplane.RolloutPropagating {
		return fmt.Errorf("partial propagation was marked effective")
	}

	if err := uploadCertificate(ctx, nodes[2].admin, v2Cert, v2Key); err != nil {
		return fmt.Errorf("update %s: %w", nodes[2].id, err)
	}
	rollout, err = cp.Rollout(rollout.ID)
	if err != nil {
		return err
	}
	fmt.Fprintln(out, "\n== after full propagation ==")
	printRollout(out, rollout)
	if !rollout.FullyEffective || rollout.State != controlplane.RolloutEffective {
		return fmt.Errorf("complete propagation was not marked effective")
	}
	if err := verifyGateways(out, nodes, ca.Certificate, v2.LeafDigest); err != nil {
		return err
	}

	rolledBack, err := cp.Rollback(ctx, rollout.ID, &controlplane.HTTPCommander{})
	if err != nil {
		return err
	}
	fmt.Fprintln(out, "\n== targeted rollback (per-node previous versions) ==")
	printRollout(out, rolledBack)
	if rolledBack.State != controlplane.RolloutRolledBack {
		return fmt.Errorf("rollback did not complete: state=%s", rolledBack.State)
	}
	for _, node := range rolledBack.Nodes {
		if node.ObservedVersion != node.BeforeVersion || node.TargetVersion != node.BeforeVersion {
			return fmt.Errorf("node %s was not rolled back to its own previous version", node.NodeID)
		}
	}
	if err := verifyGateways(out, nodes, ca.Certificate, v1.LeafDigest); err != nil {
		return err
	}
	fmt.Fprintln(out, "\ndemo complete: inventory, propagation gate, TLS handshakes, and per-node rollback verified")
	return nil
}

func startDemoNode(ctx context.Context, cp *controlplane.ControlPlane, controlURL, root string, index int, certPEM, keyPEM []byte, version *certver.Version) (demoNode, error) {
	id := fmt.Sprintf("node-%d", index)
	manager, err := certver.OpenManager(filepath.Join(root, id))
	if err != nil {
		return demoNode{}, err
	}
	snapshot, err := manager.Activate(certPEM, keyPEM, time.Now())
	if err != nil {
		return demoNode{}, err
	}
	if snapshot.Version != version.Version {
		return demoNode{}, fmt.Errorf("%s loaded unexpected version", id)
	}
	agent, err := nodeagent.New(id, manager)
	if err != nil {
		return demoNode{}, err
	}
	agent.ControlPlaneURL = controlURL
	adminURL, err := agent.Start("127.0.0.1:0")
	if err != nil {
		return demoNode{}, err
	}
	if err := agent.Report(ctx); err != nil {
		return demoNode{}, fmt.Errorf("%s initial report: %w", id, err)
	}
	if _, ok := cp.NodeReport(id); !ok {
		return demoNode{}, fmt.Errorf("%s report was not accepted", id)
	}
	gateway, err := tlsgateway.New(manager, tlsgateway.Handler(manager))
	if err != nil {
		return demoNode{}, err
	}
	if err := gateway.Start("127.0.0.1:0"); err != nil {
		return demoNode{}, err
	}
	return demoNode{id: id, admin: adminURL, agent: agent, gateway: gateway}, nil
}

func uploadCertificate(ctx context.Context, adminURL string, certPEM, keyPEM []byte) error {
	return postJSON(ctx, strings.TrimRight(adminURL, "/")+"/v1/certificates", map[string]string{
		"cert_pem": string(certPEM),
		"key_pem":  string(keyPEM),
	})
}

func postJSON(ctx context.Context, endpoint string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(string(data)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return fmt.Errorf("%s", strings.TrimSpace(string(body)))
}

func verifyGateways(out io.Writer, nodes []demoNode, rootCert *x509.Certificate, wantLeafDigest string) error {
	roots := x509.NewCertPool()
	roots.AddCert(rootCert)
	for _, node := range nodes {
		digest, err := tlsLeafDigest(node.gateway.Address(), roots)
		if err != nil {
			return fmt.Errorf("%s TLS handshake: %w", node.id, err)
		}
		if digest != wantLeafDigest {
			return fmt.Errorf("%s TLS leaf digest=%s, want %s", node.id, digest, wantLeafDigest)
		}
		fmt.Fprintf(out, "tls %s leaf=%s\n", node.id, digest)
	}
	return nil
}

func tlsLeafDigest(address string, roots *x509.CertPool) (string, error) {
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", address, &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    roots,
		ServerName: "gateway.local",
	})
	if err != nil {
		return "", err
	}
	defer conn.Close()
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return "", fmt.Errorf("no peer certificate")
	}
	sum := sha256.Sum256(certs[0].Raw)
	return hex.EncodeToString(sum[:]), nil
}
