package tempgroup

import (
	"errors"
	"sort"
	"sync"
)

var (
	ErrGroupNotFound      = errors.New("tempgroup: group not found")
	ErrMembershipNotFound = errors.New("tempgroup: membership not found")
	ErrRenewalNotFound    = errors.New("tempgroup: renewal request not found")
	ErrAppNotFound        = errors.New("tempgroup: application not found")
)

// Store 是控制台的内存存储，替代外部数据库。
type Store struct {
	mu sync.RWMutex

	groups      map[string]*Group
	memberships map[string]*Membership
	renewals    map[string]*RenewalRequest
	apps        map[string]*Application

	// events 保存已外发给依赖应用的事件，便于审计与测试断言。
	events []Notification
}

func NewStore() *Store {
	return &Store{
		groups:      make(map[string]*Group),
		memberships: make(map[string]*Membership),
		renewals:    make(map[string]*RenewalRequest),
		apps:        make(map[string]*Application),
	}
}

func (s *Store) PutGroup(g *Group) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.groups[g.ID] = g
}

func (s *Store) GetGroup(id string) (*Group, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	g, ok := s.groups[id]
	if !ok {
		return nil, ErrGroupNotFound
	}
	return g, nil
}

func (s *Store) Groups() []*Group {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*Group, 0, len(s.groups))
	for _, g := range s.groups {
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

func (s *Store) PutMembership(m *Membership) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.memberships[m.ID] = m
}

func (s *Store) GetMembership(id string) (*Membership, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	m, ok := s.memberships[id]
	if !ok {
		return nil, ErrMembershipNotFound
	}
	return m, nil
}

// Memberships 返回全部成员资格，按创建时间升序。
func (s *Store) Memberships() []*Membership {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*Membership, 0, len(s.memberships))
	for _, m := range s.memberships {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

// MembershipFor 返回用户在组内当前未失效（scheduled/active）的资格。
func (s *Store) MembershipFor(groupID, userID string) *Membership {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, m := range s.memberships {
		if m.GroupID == groupID && m.UserID == userID &&
			(m.Status == StatusActive || m.Status == StatusScheduled) {
			return m
		}
	}
	return nil
}

// MembershipsInGroup 返回组内全部资格（含历史），按创建时间升序。
func (s *Store) MembershipsInGroup(groupID string) []*Membership {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*Membership, 0)
	for _, m := range s.memberships {
		if m.GroupID == groupID {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

func (s *Store) PutRenewal(r *RenewalRequest) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.renewals[r.ID] = r
}

func (s *Store) GetRenewal(id string) (*RenewalRequest, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.renewals[id]
	if !ok {
		return nil, ErrRenewalNotFound
	}
	return r, nil
}

// RenewalsFor 返回某条资格的全部续期申请，按创建时间升序。
func (s *Store) RenewalsFor(membershipID string) []*RenewalRequest {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*RenewalRequest, 0)
	for _, r := range s.renewals {
		if r.MembershipID == membershipID {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

func (s *Store) PutApp(a *Application) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.apps[a.ID] = a
}

func (s *Store) GetApp(id string) (*Application, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.apps[id]
	if !ok {
		return nil, ErrAppNotFound
	}
	return a, nil
}

// AppsDependentOn 返回依赖指定组的全部应用，按注册时间升序。
func (s *Store) AppsDependentOn(groupID string) []*Application {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []*Application
	for _, a := range s.apps {
		for _, g := range a.DependsOn {
			if g == groupID {
				out = append(out, a)
				break
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RegisteredAt.Before(out[j].RegisteredAt) })
	return out
}

// AppendEvent 记录一条已外发的应用通知事件。
func (s *Store) AppendEvent(n Notification) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, n)
}

// Events 返回全部应用通知事件，按发送时间升序。
func (s *Store) Events() []Notification {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Notification, len(s.events))
	copy(out, s.events)
	return out
}
