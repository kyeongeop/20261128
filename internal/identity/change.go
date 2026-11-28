package identity

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"
)

// 变更单状态机。
const (
	StatusPending  = "pending_approval" // 含敏感动作，等待另一名管理员审批
	StatusApproved = "approved"         // 已批准（可能是部分批准），可应用
	StatusReady    = "ready"            // 无敏感动作，无需审批即可应用
	StatusApplied  = "applied"
	StatusRejected = "rejected"
)

var (
	// ErrSelfApproval 表示审批人与提交人为同一管理员。
	ErrSelfApproval = errors.New("sensitive changes must be approved by a different admin")
	// ErrBadState 表示当前状态不允许该操作。
	ErrBadState = errors.New("change request is in an invalid state for this operation")
	// ErrStaleHash 表示审批绑定的内容哈希与变更单不一致。
	ErrStaleHash = errors.New("approval hash does not match change content")
)

// ChangeRequest 是一次待保存的角色变更及其差异视图与审批记录。
type ChangeRequest struct {
	ID        string    `json:"id"`
	RoleID    string    `json:"role_id"`
	Requester string    `json:"requester"`
	Desired   []string  `json:"desired_actions"`
	Diff      RoleDiff  `json:"diff"`
	Hash      string    `json:"hash"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`

	Approver        string    `json:"approver,omitempty"`
	ApprovedAt      time.Time `json:"approved_at,omitempty"`
	ApprovedAdded   []string  `json:"approved_added,omitempty"`
	ApprovedRemoved []string  `json:"approved_removed,omitempty"`
	RejectedAdded   []string  `json:"rejected_added,omitempty"`
	ApprovalHash    string    `json:"approval_hash,omitempty"`
}

// ChangeService 管理变更单的提交、审批与应用。
type ChangeService struct {
	store   *Store
	changes map[string]*ChangeRequest
	now     func() time.Time
}

// NewChangeService 构建变更服务。
func NewChangeService(store *Store) *ChangeService {
	return &ChangeService{store: store, changes: map[string]*ChangeRequest{}, now: time.Now}
}

// Propose 提交一次角色变更，生成差异视图与内容哈希。
// 含敏感动作的变更进入 pending_approval，否则进入 ready。
func (cs *ChangeService) Propose(requester, roleID string, desired []string) (*ChangeRequest, error) {
	if requester == "" {
		return nil, errors.New("requester is required")
	}
	diff, err := cs.store.ComputeDiff(roleID, desired)
	if err != nil {
		return nil, err
	}
	cr := &ChangeRequest{
		ID:        newChangeID(),
		RoleID:    roleID,
		Requester: requester,
		Desired:   sortedUnique(desired),
		Diff:      diff,
		Status:    StatusReady,
		CreatedAt: cs.now().UTC(),
	}
	cr.Hash = hashChange(cr.RoleID, cr.Desired)
	if diff.HasSensitive {
		cr.Status = StatusPending
	}
	cs.changes[cr.ID] = cr
	cp := *cr
	return &cp, nil
}

// Get 返回变更单副本。
func (cs *ChangeService) Get(id string) (*ChangeRequest, error) {
	cr, ok := cs.changes[id]
	if !ok {
		return nil, fmt.Errorf("change %q: %w", id, ErrNotFound)
	}
	cp := *cr
	return &cp, nil
}

// Approve 由另一名管理员审批变更。approveActions 为差异中被批准的动作子集
// （支持只批准部分动作）；nil 表示全部批准。敏感动作必须显式出现在
// approveActions 中才会被批准，未批准的敏感动作从变更中剔除。
func (cs *ChangeService) Approve(id, approver string, approveActions []string) (*ChangeRequest, error) {
	cr, ok := cs.changes[id]
	if !ok {
		return nil, fmt.Errorf("change %q: %w", id, ErrNotFound)
	}
	if cr.Status != StatusPending {
		return nil, fmt.Errorf("approve: %w (status %s)", ErrBadState, cr.Status)
	}
	if approver == "" {
		return nil, errors.New("approver is required")
	}
	if approver == cr.Requester {
		return nil, ErrSelfApproval
	}

	approveAll := approveActions == nil
	allowed := map[string]bool{}
	for _, a := range approveActions {
		allowed[a] = true
	}
	inDiff := map[string]bool{}
	for _, e := range append(cr.Diff.Added, cr.Diff.Removed...) {
		inDiff[e.Action] = true
	}
	for a := range allowed {
		if !inDiff[a] {
			return nil, fmt.Errorf("action %q is not part of the diff", a)
		}
	}

	var approvedAdded, approvedRemoved, rejected []string
	for _, e := range cr.Diff.Added {
		if approveAll || allowed[e.Action] || !e.Sensitive {
			approvedAdded = append(approvedAdded, e.Action)
		} else {
			rejected = append(rejected, e.Action)
		}
	}
	for _, e := range cr.Diff.Removed {
		if approveAll || allowed[e.Action] || !e.Sensitive {
			approvedRemoved = append(approvedRemoved, e.Action)
		} else {
			rejected = append(rejected, e.Action)
		}
	}
	sort.Strings(approvedAdded)
	sort.Strings(approvedRemoved)
	sort.Strings(rejected)

	cr.Approver = approver
	cr.ApprovedAt = cs.now().UTC()
	cr.ApprovedAdded = approvedAdded
	cr.ApprovedRemoved = approvedRemoved
	cr.RejectedAdded = rejected
	cr.ApprovalHash = cr.Hash
	cr.Status = StatusApproved
	cp := *cr
	return &cp, nil
}

// Reject 驳回待审批的变更。
func (cs *ChangeService) Reject(id, approver string) (*ChangeRequest, error) {
	cr, ok := cs.changes[id]
	if !ok {
		return nil, fmt.Errorf("change %q: %w", id, ErrNotFound)
	}
	if cr.Status != StatusPending {
		return nil, fmt.Errorf("reject: %w (status %s)", ErrBadState, cr.Status)
	}
	if approver == cr.Requester {
		return nil, ErrSelfApproval
	}
	cr.Approver = approver
	cr.ApprovedAt = cs.now().UTC()
	cr.Status = StatusRejected
	cp := *cr
	return &cp, nil
}

// Apply 应用已批准（或无需审批）的变更：仅写入被批准的动作子集。
func (cs *ChangeService) Apply(id string) (*ChangeRequest, error) {
	cr, ok := cs.changes[id]
	if !ok {
		return nil, fmt.Errorf("change %q: %w", id, ErrNotFound)
	}
	switch cr.Status {
	case StatusReady:
		cr.ApprovedAdded = actionsOf(cr.Diff.Added)
		cr.ApprovedRemoved = actionsOf(cr.Diff.Removed)
		cr.ApprovalHash = cr.Hash
	case StatusApproved:
		if cr.ApprovalHash != cr.Hash {
			return nil, ErrStaleHash
		}
	default:
		return nil, fmt.Errorf("apply: %w (status %s)", ErrBadState, cr.Status)
	}

	role, err := cs.store.Role(cr.RoleID)
	if err != nil {
		return nil, err
	}
	next := map[string]bool{}
	for _, a := range role.Actions {
		next[a] = true
	}
	for _, a := range cr.ApprovedRemoved {
		delete(next, a)
	}
	for _, a := range cr.ApprovedAdded {
		next[a] = true
	}
	role.Actions = keys(next)
	if err := cs.store.PutRole(role); err != nil {
		return nil, err
	}
	cr.Status = StatusApplied
	cp := *cr
	return &cp, nil
}

// hashChange 对变更内容（角色 + 目标动作集合）计算 SHA-256 绑定哈希。
func hashChange(roleID string, desired []string) string {
	payload, _ := json.Marshal(struct {
		Role    string   `json:"role"`
		Desired []string `json:"desired"`
	}{Role: roleID, Desired: sortedUnique(desired)})
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

func newChangeID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return "chg_" + hex.EncodeToString(b[:])
}

func actionsOf(entries []DiffEntry) []string {
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.Action)
	}
	sort.Strings(out)
	return out
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
