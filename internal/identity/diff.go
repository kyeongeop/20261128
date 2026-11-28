package identity

import (
	"sort"
	"strconv"
)

// DiffEntry 描述单个动作维度的变更。
type DiffEntry struct {
	Action    string `json:"action"`
	Sensitive bool   `json:"sensitive"`
}

// InheritedImpact 描述变更对下游继承角色有效权限的影响。
type InheritedImpact struct {
	RoleID   string   `json:"role_id"`
	RoleName string   `json:"role_name"`
	Gained   []string `json:"gained,omitempty"`
	Lost     []string `json:"lost,omitempty"`
}

// RoleDiff 是保存前的差异视图：直接新增、直接移除与继承影响。
type RoleDiff struct {
	RoleID       string            `json:"role_id"`
	Added        []DiffEntry       `json:"added"`
	Removed      []DiffEntry       `json:"removed"`
	Inherited    []InheritedImpact `json:"inherited_impact"`
	HasSensitive bool              `json:"has_sensitive"`
}

// ComputeDiff 对比角色当前直接动作与目标动作集合，生成差异视图。
// 继承影响通过对每个下游角色重算有效集合得出。
func (s *Store) ComputeDiff(roleID string, desired []string) (RoleDiff, error) {
	role, err := s.Role(roleID)
	if err != nil {
		return RoleDiff{}, err
	}
	desired = sortedUnique(desired)
	for _, a := range desired {
		if _, ok := s.actions[a]; !ok {
			return RoleDiff{}, &UnknownActionError{Action: a}
		}
	}

	current := map[string]bool{}
	for _, a := range role.Actions {
		current[a] = true
	}
	next := map[string]bool{}
	for _, a := range desired {
		next[a] = true
	}

	diff := RoleDiff{RoleID: roleID}
	for a := range next {
		if !current[a] {
			diff.Added = append(diff.Added, s.entry(a))
		}
	}
	for a := range current {
		if !next[a] {
			diff.Removed = append(diff.Removed, s.entry(a))
		}
	}
	sort.Slice(diff.Added, func(i, j int) bool { return diff.Added[i].Action < diff.Added[j].Action })
	sort.Slice(diff.Removed, func(i, j int) bool { return diff.Removed[i].Action < diff.Removed[j].Action })
	for _, e := range append(diff.Added, diff.Removed...) {
		if e.Sensitive {
			diff.HasSensitive = true
			break
		}
	}

	impacts, err := s.inheritedImpact(roleID, desired)
	if err != nil {
		return RoleDiff{}, err
	}
	diff.Inherited = impacts
	return diff, nil
}

// inheritedImpact 假设 roleID 的直接动作变为 desired，计算每个下游角色
// 有效动作集合的变化。
func (s *Store) inheritedImpact(roleID string, desired []string) ([]InheritedImpact, error) {
	dependents := s.Dependents(roleID)
	if len(dependents) == 0 {
		return nil, nil
	}
	before := map[string]map[string]bool{}
	for _, dep := range dependents {
		eff, err := s.EffectiveActions(dep)
		if err != nil {
			return nil, err
		}
		before[dep] = eff
	}

	original := s.roles[roleID].Actions
	s.roles[roleID].Actions = sortedUnique(desired)
	defer func() { s.roles[roleID].Actions = original }()

	var impacts []InheritedImpact
	for _, dep := range dependents {
		after, err := s.EffectiveActions(dep)
		if err != nil {
			return nil, err
		}
		var gained, lost []string
		for a := range after {
			if !before[dep][a] {
				gained = append(gained, a)
			}
		}
		for a := range before[dep] {
			if !after[a] {
				lost = append(lost, a)
			}
		}
		if len(gained) == 0 && len(lost) == 0 {
			continue
		}
		sort.Strings(gained)
		sort.Strings(lost)
		impacts = append(impacts, InheritedImpact{
			RoleID:   dep,
			RoleName: s.roles[dep].Name,
			Gained:   gained,
			Lost:     lost,
		})
	}
	return impacts, nil
}

func (s *Store) entry(actionID string) DiffEntry {
	a, ok := s.actions[actionID]
	return DiffEntry{Action: actionID, Sensitive: ok && a.Sensitive}
}

// UnknownActionError 表示目标集合包含未注册动作。
type UnknownActionError struct {
	Action string
}

func (e *UnknownActionError) Error() string {
	return "unknown action " + strconv.Quote(e.Action)
}
