package store

import "time"

type NodeType string

const (
	NodeFolder NodeType = "folder"
	NodeFile   NodeType = "file"
)

const (
	RoleNone    = "none"
	RoleViewer  = "viewer"
	RoleEditor  = "editor"
	RoleManager = "manager"
)

type User struct {
	ID          string `json:"id"`
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
}

type Node struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Type      NodeType  `json:"type"`
	ParentID  string    `json:"parent_id,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type NodeView struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Type     NodeType `json:"type"`
	ParentID string   `json:"parent_id,omitempty"`
	Path     string   `json:"path"`
	Level    int      `json:"level"`
}

type TreeNode struct {
	NodeView
	Children []*TreeNode `json:"children,omitempty"`
}

type Grant struct {
	UserID string `json:"user_id"`
	Role   string `json:"role"`
}

type PermissionSource struct {
	Kind   string `json:"kind"`
	NodeID string `json:"node_id"`
	Path   string `json:"path"`
	Level  int    `json:"level"`
}

type ResolvedPermission struct {
	User   User             `json:"user"`
	Role   string           `json:"role"`
	Source PermissionSource `json:"source"`
}

type ExplicitPermission struct {
	User         User   `json:"user"`
	Role         string `json:"role"`
	Scope        string `json:"scope"`
	AffectsNodes int    `json:"affects_nodes"`
}

type ChainEntry struct {
	Node   NodeView `json:"node"`
	Grants []Grant  `json:"grants,omitempty"`
}

type Permissions struct {
	Node      NodeView             `json:"node"`
	Effective []ResolvedPermission `json:"effective"`
	Denied    []ResolvedPermission `json:"denied,omitempty"`
	Explicit  []ExplicitPermission `json:"explicit"`
	Chain     []ChainEntry         `json:"chain"`
}

type State struct {
	Version int                          `json:"version"`
	Users   map[string]User              `json:"users"`
	Nodes   map[string]*Node             `json:"nodes"`
	Grants  map[string]map[string]string `json:"grants"`
}

type CreateNodeInput struct {
	ParentID string   `json:"parent_id"`
	Name     string   `json:"name"`
	Type     NodeType `json:"type"`
}

type CreateUserInput struct {
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
}

type MoveNodeInput struct {
	ParentID string `json:"parent_id"`
}

func validRole(role string) bool {
	switch role {
	case RoleNone, RoleViewer, RoleEditor, RoleManager:
		return true
	default:
		return false
	}
}
