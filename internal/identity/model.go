package identity

import (
	"errors"
	"fmt"
	"sort"
)

// Action 表示一个可授予的权限动作。
type Action struct {
	ID        string `json:"id"`
	Sensitive bool   `json:"sensitive"`
}

// Role 表示一个角色，可通过 Inherits 继承其他角色的动作。
type Role struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Actions  []string `json:"actions"`
	Inherits []string `json:"inherits"`
}

// ErrNotFound 表示目标资源不存在。
var ErrNotFound = errors.New("not found")

// Store 是角色与动作目录的内存存储，由本地 JSON 夹具加载。
type Store struct {
	actions map[string]Action
	roles   map[string]*Role
}

// NewStore 构建空存储。
func NewStore() *Store {
	return &Store{actions: map[string]Action{}, roles: map[string]*Role{}}
}

// AddAction 注册动作目录项。
func (s *Store) AddAction(a Action) error {
	if a.ID == "" {
		return errors.New("action id is required")
	}
	s.actions[a.ID] = a
	return nil
}

// PutRole 新增或整体替换角色定义。
func (s *Store) PutRole(r Role) error {
	if r.ID == "" {
		return errors.New("role id is required")
	}
	for _, a := range r.Actions {
		if _, ok := s.actions[a]; !ok {
			return fmt.Errorf("unknown action %q", a)
		}
	}
	cp := r
	cp.Actions = sortedUnique(r.Actions)
	cp.Inherits = sortedUnique(r.Inherits)
	s.roles[r.ID] = &cp
	return nil
}

// Role 返回角色副本。
func (s *Store) Role(id string) (Role, error) {
	r, ok := s.roles[id]
	if !ok {
		return Role{}, fmt.Errorf("role %q: %w", id, ErrNotFound)
	}
	return *r, nil
}

// Roles 返回全部角色（按 ID 排序）。
func (s *Store) Roles() []Role {
	ids := make([]string, 0, len(s.roles))
	for id := range s.roles {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]Role, 0, len(ids))
	for _, id := range ids {
		out = append(out, *s.roles[id])
	}
	return out
}

// Action 返回动作目录项。
func (s *Store) Action(id string) (Action, bool) {
	a, ok := s.actions[id]
	return a, ok
}

// EffectiveActions 计算角色的有效动作集合（自身 + 祖先继承）。
// 继承环会被安全地忽略。
func (s *Store) EffectiveActions(roleID string) (map[string]bool, error) {
	if _, ok := s.roles[roleID]; !ok {
		return nil, fmt.Errorf("role %q: %w", roleID, ErrNotFound)
	}
	eff := map[string]bool{}
	visited := map[string]bool{}
	var walk func(id string)
	walk = func(id string) {
		if visited[id] {
			return
		}
		visited[id] = true
		r, ok := s.roles[id]
		if !ok {
			return
		}
		for _, a := range r.Actions {
			eff[a] = true
		}
		for _, p := range r.Inherits {
			walk(p)
		}
	}
	walk(roleID)
	return eff, nil
}

// Dependents 返回直接或间接继承 parentID 的角色 ID（按序）。
func (s *Store) Dependents(parentID string) []string {
	children := map[string][]string{}
	for _, r := range s.roles {
		for _, p := range r.Inherits {
			children[p] = append(children[p], r.ID)
		}
	}
	var out []string
	visited := map[string]bool{}
	var walk func(id string)
	walk = func(id string) {
		for _, c := range children[id] {
			if visited[c] {
				continue
			}
			visited[c] = true
			out = append(out, c)
			walk(c)
		}
	}
	walk(parentID)
	sort.Strings(out)
	return out
}

func sortedUnique(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, v := range in {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}
