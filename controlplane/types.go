// Package controlplane validates certificate consistency across gateway nodes
// and tracks rollouts and targeted rollbacks.
package controlplane

import "time"

// Member is a node expected to participate in certificate consistency checks.
type Member struct {
	ID           string    `json:"id"`
	AdminURL     string    `json:"admin_url,omitempty"`
	RegisteredAt time.Time `json:"registered_at"`
}

// Report is a node-local certificate snapshot plus its heartbeat time.
type Report struct {
	NodeID      string    `json:"node_id"`
	Version     string    `json:"version"`
	LeafDigest  string    `json:"leaf_digest"`
	ChainDigest string    `json:"chain_digest"`
	Subject     string    `json:"subject,omitempty"`
	DNSNames    []string  `json:"dns_names,omitempty"`
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
	EffectiveAt time.Time `json:"effective_at"`
	ReportedAt  time.Time `json:"reported_at"`
}

// NodeStatus is the control-plane view shown for one node.
type NodeStatus struct {
	NodeID      string    `json:"node_id"`
	AdminURL    string    `json:"admin_url,omitempty"`
	Version     string    `json:"version"`
	LeafDigest  string    `json:"leaf_digest"`
	ChainDigest string    `json:"chain_digest"`
	EffectiveAt time.Time `json:"effective_at"`
	ReportedAt  time.Time `json:"reported_at"`
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
	Fresh       bool      `json:"fresh"`
	ValidNow    bool      `json:"valid_now"`
	InSync      bool      `json:"in_sync"`
	Issues      []string  `json:"issues,omitempty"`
}

// Inventory is the complete cross-node certificate version list.
type Inventory struct {
	GeneratedAt    time.Time    `json:"generated_at"`
	Consistent     bool         `json:"consistent"`
	Version        string       `json:"version,omitempty"`
	ExpectedNodes  int          `json:"expected_nodes"`
	ReportingNodes int          `json:"reporting_nodes"`
	MissingNodeIDs []string     `json:"missing_node_ids,omitempty"`
	Nodes          []NodeStatus `json:"nodes"`
	Issues         []string     `json:"issues,omitempty"`
}

// RolloutState describes the cluster-wide propagation phase.
type RolloutState string

const (
	RolloutPropagating RolloutState = "propagating"
	RolloutEffective   RolloutState = "effective"
	RolloutRollingBack RolloutState = "rolling_back"
	RolloutRolledBack  RolloutState = "rolled_back"
	RolloutFailed      RolloutState = "failed"
)

// NodeRolloutState describes one node's propagation or rollback state.
type NodeRolloutState string

const (
	NodePropagating     NodeRolloutState = "propagating"
	NodeEffective       NodeRolloutState = "effective"
	NodeRollbackPending NodeRolloutState = "rollback_pending"
	NodeRolledBack      NodeRolloutState = "rolled_back"
	NodeFailed          NodeRolloutState = "failed"
)

// RolloutNode pins the before/target/observed versions for a single node, so a
// rollback can address every node independently.
type RolloutNode struct {
	NodeID              string           `json:"node_id"`
	AdminURL            string           `json:"admin_url,omitempty"`
	BeforeVersion       string           `json:"before_version"`
	TargetVersion       string           `json:"target_version"`
	ObservedVersion     string           `json:"observed_version"`
	ObservedEffectiveAt time.Time        `json:"observed_effective_at"`
	State               NodeRolloutState `json:"state"`
	Error               string           `json:"error,omitempty"`
}

// Rollout is the auditable control-plane record for a certificate version.
type Rollout struct {
	ID               string        `json:"id"`
	TargetVersion    string        `json:"target_version"`
	State            RolloutState  `json:"state"`
	StartedAt        time.Time     `json:"started_at"`
	FullyEffective   bool          `json:"fully_effective"`
	FullyEffectiveAt *time.Time    `json:"fully_effective_at,omitempty"`
	FinishedAt       *time.Time    `json:"finished_at,omitempty"`
	Nodes            []RolloutNode `json:"nodes"`
}
