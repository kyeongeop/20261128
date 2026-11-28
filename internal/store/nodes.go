package store

import (
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"
)

func (s *Store) Users() []User {
	s.mu.RLock()
	defer s.mu.RUnlock()
	users := make([]User, 0, len(s.state.Users))
	for _, user := range s.state.Users {
		users = append(users, user)
	}
	sort.Slice(users, func(i, j int) bool {
		left := strings.ToLower(users[i].Username + "\x00" + users[i].ID)
		right := strings.ToLower(users[j].Username + "\x00" + users[j].ID)
		return left < right
	})
	return users
}

func (s *Store) CreateUser(input CreateUserInput) (User, error) {
	input.Username = strings.TrimSpace(input.Username)
	input.DisplayName = strings.TrimSpace(input.DisplayName)
	if input.Username == "" || input.DisplayName == "" {
		return User{}, fmt.Errorf("%w: username and display_name are required", ErrInvalid)
	}
	if utf8.RuneCountInString(input.Username) > 64 || utf8.RuneCountInString(input.DisplayName) > 120 {
		return User{}, fmt.Errorf("%w: user name is too long", ErrInvalid)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	id, err := newID("user")
	if err != nil {
		return User{}, err
	}
	user := User{ID: id, Username: input.Username, DisplayName: input.DisplayName}
	s.state.Users[id] = user
	if err := s.saveLocked(); err != nil {
		delete(s.state.Users, id)
		return User{}, err
	}
	return user, nil
}

func (s *Store) Node(id string) (NodeView, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	node, ok := s.state.Nodes[id]
	if !ok {
		return NodeView{}, fmt.Errorf("%w: node %q", ErrNotFound, id)
	}
	return s.nodeViewLocked(node), nil
}

func (s *Store) Nodes() []NodeView {
	s.mu.RLock()
	defer s.mu.RUnlock()
	nodes := make([]NodeView, 0, len(s.state.Nodes))
	for _, node := range s.state.Nodes {
		nodes = append(nodes, s.nodeViewLocked(node))
	}
	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].Path == nodes[j].Path {
			return nodes[i].ID < nodes[j].ID
		}
		return nodes[i].Path < nodes[j].Path
	})
	return nodes
}

func (s *Store) Tree() *TreeNode {
	s.mu.RLock()
	defer s.mu.RUnlock()
	root := s.state.Nodes[RootID]
	if root == nil {
		return nil
	}
	return s.subtreeLocked(root)
}

func (s *Store) subtreeLocked(node *Node) *TreeNode {
	view := s.nodeViewLocked(node)
	tree := &TreeNode{NodeView: view}
	children := make([]*Node, 0)
	for _, candidate := range s.state.Nodes {
		if candidate.ParentID == node.ID {
			children = append(children, candidate)
		}
	}
	sort.Slice(children, func(i, j int) bool {
		if children[i].Type != children[j].Type {
			return children[i].Type == NodeFolder
		}
		left := strings.ToLower(children[i].Name)
		right := strings.ToLower(children[j].Name)
		if left == right {
			return children[i].ID < children[j].ID
		}
		return left < right
	})
	for _, child := range children {
		tree.Children = append(tree.Children, s.subtreeLocked(child))
	}
	return tree
}

func (s *Store) CreateNode(input CreateNodeInput) (NodeView, error) {
	input.Name = strings.TrimSpace(input.Name)
	if input.ParentID == "" {
		input.ParentID = RootID
	}
	if err := validateName(input.Name); err != nil {
		return NodeView{}, err
	}
	if input.Type != NodeFolder && input.Type != NodeFile {
		return NodeView{}, fmt.Errorf("%w: type must be folder or file", ErrInvalid)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	parent, ok := s.state.Nodes[input.ParentID]
	if !ok {
		return NodeView{}, fmt.Errorf("%w: parent %q", ErrNotFound, input.ParentID)
	}
	if parent.Type != NodeFolder {
		return NodeView{}, fmt.Errorf("%w: parent must be a folder", ErrInvalid)
	}
	if s.siblingNameTakenLocked(input.ParentID, input.Name, "") {
		return NodeView{}, fmt.Errorf("%w: a sibling named %q already exists", ErrConflict, input.Name)
	}

	id, err := newID(string(input.Type))
	if err != nil {
		return NodeView{}, err
	}
	now := s.now().UTC()
	node := &Node{
		ID:        id,
		Name:      input.Name,
		Type:      input.Type,
		ParentID:  input.ParentID,
		CreatedAt: now,
		UpdatedAt: now,
	}
	s.state.Nodes[id] = node
	if err := s.saveLocked(); err != nil {
		delete(s.state.Nodes, id)
		return NodeView{}, err
	}
	return s.nodeViewLocked(node), nil
}

func (s *Store) MoveNode(nodeID, newParentID string) (NodeView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	node, ok := s.state.Nodes[nodeID]
	if !ok {
		return NodeView{}, fmt.Errorf("%w: node %q", ErrNotFound, nodeID)
	}
	if nodeID == RootID {
		return NodeView{}, fmt.Errorf("%w: the root folder cannot be moved", ErrProtected)
	}
	parent, ok := s.state.Nodes[newParentID]
	if !ok {
		return NodeView{}, fmt.Errorf("%w: destination %q", ErrNotFound, newParentID)
	}
	if parent.Type != NodeFolder {
		return NodeView{}, fmt.Errorf("%w: destination must be a folder", ErrInvalid)
	}
	if newParentID == node.ParentID {
		return s.nodeViewLocked(node), nil
	}
	if newParentID == nodeID || s.isDescendantLocked(newParentID, nodeID) {
		return NodeView{}, fmt.Errorf("%w: a folder cannot be moved into itself or its descendants", ErrInvalid)
	}
	if s.siblingNameTakenLocked(newParentID, node.Name, nodeID) {
		return NodeView{}, fmt.Errorf("%w: a sibling named %q already exists", ErrConflict, node.Name)
	}

	oldParent := node.ParentID
	node.ParentID = newParentID
	node.UpdatedAt = s.now().UTC()
	if err := s.saveLocked(); err != nil {
		node.ParentID = oldParent
		return NodeView{}, err
	}
	return s.nodeViewLocked(node), nil
}

func (s *Store) DeleteNode(nodeID string) error {
	if nodeID == RootID {
		return fmt.Errorf("%w: the root folder cannot be deleted", ErrProtected)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.state.Nodes[nodeID]; !ok {
		return fmt.Errorf("%w: node %q", ErrNotFound, nodeID)
	}
	ids := s.descendantIDsLocked(nodeID)
	ids = append(ids, nodeID)
	backupNodes := make(map[string]*Node, len(ids))
	backupGrants := make(map[string]map[string]string)
	for _, id := range ids {
		backupNodes[id] = s.state.Nodes[id]
		delete(s.state.Nodes, id)
		if grants, ok := s.state.Grants[id]; ok {
			backupGrants[id] = grants
			delete(s.state.Grants, id)
		}
	}
	if err := s.saveLocked(); err != nil {
		for id, node := range backupNodes {
			s.state.Nodes[id] = node
		}
		for id, grants := range backupGrants {
			s.state.Grants[id] = grants
		}
		return err
	}
	return nil
}

func (s *Store) nodeViewLocked(node *Node) NodeView {
	chain := s.chainFromNodeLocked(node)
	parts := make([]string, 0, len(chain))
	for _, item := range chain {
		parts = append(parts, item.Name)
	}
	return NodeView{
		ID:       node.ID,
		Name:     node.Name,
		Type:     node.Type,
		ParentID: node.ParentID,
		Path:     "/" + strings.Join(parts, "/"),
		Level:    len(chain),
	}
}

func (s *Store) chainFromNodeLocked(node *Node) []*Node {
	chain := make([]*Node, 0, 8)
	visited := make(map[string]bool)
	for current := node; current != nil; {
		if visited[current.ID] {
			break
		}
		visited[current.ID] = true
		chain = append(chain, current)
		if current.ParentID == "" {
			break
		}
		next, ok := s.state.Nodes[current.ParentID]
		if !ok || next.ID == current.ID {
			break
		}
		current = next
	}
	for left, right := 0, len(chain)-1; left < right; left, right = left+1, right-1 {
		chain[left], chain[right] = chain[right], chain[left]
	}
	return chain
}

func (s *Store) chainLocked(nodeID string) ([]*Node, error) {
	node, ok := s.state.Nodes[nodeID]
	if !ok {
		return nil, fmt.Errorf("%w: node %q", ErrNotFound, nodeID)
	}
	chain := s.chainFromNodeLocked(node)
	if len(chain) == 0 || chain[0].ID != RootID {
		return nil, fmt.Errorf("%w: node %q is detached from the root", ErrInvalid, nodeID)
	}
	return chain, nil
}

func (s *Store) isDescendantLocked(candidateID, ancestorID string) bool {
	visited := make(map[string]bool)
	for current := s.state.Nodes[candidateID]; current != nil; {
		if visited[current.ID] {
			return false
		}
		visited[current.ID] = true
		if current.ParentID == ancestorID {
			return true
		}
		if current.ParentID == "" {
			return false
		}
		next := s.state.Nodes[current.ParentID]
		if next == nil || next.ID == current.ID {
			return false
		}
		current = next
	}
	return false
}

func (s *Store) descendantIDsLocked(nodeID string) []string {
	result := make([]string, 0)
	queue := []string{nodeID}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		for id, node := range s.state.Nodes {
			if node.ParentID == current {
				result = append(result, id)
				queue = append(queue, id)
			}
		}
	}
	return result
}

func (s *Store) siblingNameTakenLocked(parentID, name, exceptID string) bool {
	for id, node := range s.state.Nodes {
		if id != exceptID && node.ParentID == parentID && strings.EqualFold(node.Name, name) {
			return true
		}
	}
	return false
}

func validateName(name string) error {
	if name == "" {
		return fmt.Errorf("%w: name is required", ErrInvalid)
	}
	if name == "." || name == ".." {
		return fmt.Errorf("%w: invalid name", ErrInvalid)
	}
	if strings.ContainsAny(name, "/\\\x00") {
		return fmt.Errorf("%w: name cannot contain path separators", ErrInvalid)
	}
	if utf8.RuneCountInString(name) > 120 {
		return fmt.Errorf("%w: name is too long", ErrInvalid)
	}
	return nil
}
