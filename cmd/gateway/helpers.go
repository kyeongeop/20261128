package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/kyeongeop/20261128/controlplane"
)

func startHTTP(handler http.Handler) (string, func(), error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	server := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		_ = server.Serve(listener)
	}()
	stop := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = server.Shutdown(ctx)
	}
	return "http://" + listener.Addr().String(), stop, nil
}

func waitFor(timeout time.Duration, condition func() bool) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if condition() {
			return nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	if condition() {
		return nil
	}
	return errors.New("condition not met before timeout")
}

func printInventory(out io.Writer, inventory controlplane.Inventory) {
	fmt.Fprintf(out, "consistent=%t version=%s nodes=%d/%d\n",
		inventory.Consistent, inventory.Version, inventory.ReportingNodes, inventory.ExpectedNodes)
	for _, node := range inventory.Nodes {
		fmt.Fprintf(out, "%-7s version=%s leaf=%s effective=%s fresh=%t valid=%t in_sync=%t\n",
			node.NodeID, node.Version, node.LeafDigest,
			node.EffectiveAt.Format(time.RFC3339Nano), node.Fresh, node.ValidNow, node.InSync)
	}
	for _, issue := range inventory.Issues {
		fmt.Fprintf(out, "issue: %s\n", issue)
	}
}

func printRollout(out io.Writer, rollout controlplane.Rollout) {
	fmt.Fprintf(out, "state=%s fully_effective=%t fully_effective_at=%s\n",
		rollout.State, rollout.FullyEffective, formatTime(rollout.FullyEffectiveAt))
	for _, node := range rollout.Nodes {
		fmt.Fprintf(out, "%-7s state=%-17s before=%s target=%s observed=%s effective=%s",
			node.NodeID, node.State, shortVersion(node.BeforeVersion), shortVersion(node.TargetVersion),
			shortVersion(node.ObservedVersion), node.ObservedEffectiveAt.Format(time.RFC3339Nano))
		if node.Error != "" {
			fmt.Fprintf(out, " error=%q", node.Error)
		}
		fmt.Fprintln(out)
	}
}

func shortVersion(version string) string {
	const keep = 19
	if len(version) <= keep {
		return version
	}
	return version[:keep] + "..."
}

func formatTime(value *time.Time) string {
	if value == nil {
		return "-"
	}
	return value.Format(time.RFC3339Nano)
}
