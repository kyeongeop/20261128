package store

import (
	"fmt"
	"sort"
	"strings"
)

func (s *Store) ResolvePermissions(nodeID string) (Permissions, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	chain, err := s.chainLocked(nodeID)
	if err != nil {
		return Permissions{}, err
	}
	target := chain[len(chain)-1]
	users := s.sortedUsersLocked()
	result := Permissions{
		Node:      s.nodeViewLocked(target),
		Effective: make([]ResolvedPermission, 0),
		Denied:    make([]ResolvedPermission, 0),
		Explicit:  make([]ExplicitPermission, 0),
		Chain:     make([]ChainEntry, 0, len(chain)),
	}

	for _, user := range users {
		var source *Node
		role := ""
		for _, ancestor := range chain {
			candidate, ok := s.state.Grants[ancestor.ID][user.ID]
			if !ok {
				continue
			}
			source = ancestor
			role = candidate
		}
		if source == nil {
			continue
		}
		resolved := ResolvedPermission{
			User: user,
			Role: role,
			Source: PermissionSource{
				Kind:   sourceKind(source.ID, target.ID),
				NodeID: source.ID,
				Path:   s.nodeViewLocked(source).Path,
				Level:  nodeLevel(chain, source.ID),
			},
		}
		if role == RoleNone {
			result.Denied = append(result.Denied, resolved)
		} else {
			result.Effective = append(result.Effective, resolved)
		}
	}

	for _, grant := range s.sortedGrantsLocked(nodeID) {
		user := s.state.Users[grant.UserID]
		scope := "self"
		affects := 0
		if target.Type == NodeFolder {
			scope = "descendants"
			affects = len(s.descendantIDsLocked(nodeID))
		}
		result.Explicit = append(result.Explicit, ExplicitPermission{
			User:         user,
			Role:         grant.Role,
			Scope:        scope,
			AffectsNodes: affects,
		})
	}

	for index, ancestor := range chain {
		result.Chain = append(result.Chain, ChainEntry{
			Node: NodeView{
				ID:       ancestor.ID,
				Name:     ancestor.Name,
				Type:     ancestor.Type,
				ParentID: ancestor.ParentID,
				Path:     s.nodeViewLocked(ancestor).Path,
				Level:    index + 1,
			},
			Grants: s.sortedGrantsLocked(ancestor.ID),
		})
	}
	return result, nil
}

func (s *Store) SetPermissions(nodeID string, entries []Grant) (Permissions, error) {
	s.mu.Lock()
	seen := make(map[string]bool, len(entries))
	clean := make([]Grant, 0, len(entries))
	for _, entry := range entries {
		entry.UserID = strings.TrimSpace(entry.UserID)
		entry.Role = strings.ToLower(strings.TrimSpace(entry.Role))
		if entry.UserID == "" {
			s.mu.Unlock()
			return Permissions{}, fmt.Errorf("%w: user_id is required", ErrInvalid)
		}
		if _, ok := s.state.Users[entry.UserID]; !ok {
			s.mu.Unlock()
			return Permissions{}, fmt.Errorf("%w: user %q", ErrNotFound, entry.UserID)
		}
		if !validRole(entry.Role) {
			s.mu.Unlock()
			return Permissions{}, fmt.Errorf("%w: role %q", ErrInvalid, entry.Role)
		}
		if seen[entry.UserID] {
			s.mu.Unlock()
			return Permissions{}, fmt.Errorf("%w: duplicate user %q", ErrInvalid, entry.UserID)
		}
		seen[entry.UserID] = true
		clean = append(clean, entry)
	}
	if _, ok := s.state.Nodes[nodeID]; !ok {
		s.mu.Unlock()
		return Permissions{}, fmt.Errorf("%w: node %q", ErrNotFound, nodeID)
	}

	old, hadOld := s.state.Grants[nodeID]
	if len(clean) == 0 {
		delete(s.state.Grants, nodeID)
	} else {
		grants := make(map[string]string, len(clean))
		for _, entry := range clean {
			grants[entry.UserID] = entry.Role
		}
		s.state.Grants[nodeID] = grants
	}
	if err := s.saveLocked(); err != nil {
		if hadOld {
			s.state.Grants[nodeID] = old
		} else {
			delete(s.state.Grants, nodeID)
		}
		s.mu.Unlock()
		return Permissions{}, err
	}
	s.mu.Unlock()
	return s.ResolvePermissions(nodeID)
}

func (s *Store) SetPermission(nodeID, userID, role string) (Permissions, error) {
	role = strings.ToLower(strings.TrimSpace(role))
	if !validRole(role) {
		return Permissions{}, fmt.Errorf("%w: role %q", ErrInvalid, role)
	}

	s.mu.Lock()
	if _, ok := s.state.Nodes[nodeID]; !ok {
		s.mu.Unlock()
		return Permissions{}, fmt.Errorf("%w: node %q", ErrNotFound, nodeID)
	}
	if _, ok := s.state.Users[userID]; !ok {
		s.mu.Unlock()
		return Permissions{}, fmt.Errorf("%w: user %q", ErrNotFound, userID)
	}
	grants, hadNode := s.state.Grants[nodeID]
	if grants == nil {
		grants = make(map[string]string)
	}
	oldRole, hadRole := grants[userID]
	grants[userID] = role
	s.state.Grants[nodeID] = grants
	if err := s.saveLocked(); err != nil {
		if hadNode {
			grants[userID] = oldRole
			if !hadRole {
				delete(grants, userID)
			}
		} else {
			delete(s.state.Grants, nodeID)
		}
		s.mu.Unlock()
		return Permissions{}, err
	}
	s.mu.Unlock()
	return s.ResolvePermissions(nodeID)
}

func (s *Store) DeletePermission(nodeID, userID string) (Permissions, error) {
	s.mu.Lock()
	if _, ok := s.state.Nodes[nodeID]; !ok {
		s.mu.Unlock()
		return Permissions{}, fmt.Errorf("%w: node %q", ErrNotFound, nodeID)
	}
	grants, hadNode := s.state.Grants[nodeID]
	oldRole, hadRole := grants[userID]
	if hadRole {
		delete(grants, userID)
		if len(grants) == 0 {
			delete(s.state.Grants, nodeID)
		}
	}
	if err := s.saveLocked(); err != nil {
		if hadNode {
			s.state.Grants[nodeID] = grants
		}
		if hadRole {
			grants[userID] = oldRole
		}
		s.mu.Unlock()
		return Permissions{}, err
	}
	s.mu.Unlock()
	return s.ResolvePermissions(nodeID)
}

func (s *Store) sortedUsersLocked() []User {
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

func (s *Store) sortedGrantsLocked(nodeID string) []Grant {
	grants := make([]Grant, 0, len(s.state.Grants[nodeID]))
	for userID, role := range s.state.Grants[nodeID] {
		grants = append(grants, Grant{UserID: userID, Role: role})
	}
	sort.Slice(grants, func(i, j int) bool {
		left := s.state.Users[grants[i].UserID]
		right := s.state.Users[grants[j].UserID]
		leftKey := strings.ToLower(left.Username + "\x00" + grants[i].UserID)
		rightKey := strings.ToLower(right.Username + "\x00" + grants[j].UserID)
		return leftKey < rightKey
	})
	return grants
}

func sourceKind(sourceID, targetID string) string {
	if sourceID == targetID {
		return "override"
	}
	return "inherited"
}

func nodeLevel(chain []*Node, nodeID string) int {
	for index, node := range chain {
		if node.ID == nodeID {
			return index + 1
		}
	}
	return 0
}
