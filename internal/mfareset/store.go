package mfareset

import (
	"errors"
	"sort"
	"sync"
)

var ErrNotFound = errors.New("mfareset: request not found")

// Store 是申请的内存存储，替代外部数据库。
type Store struct {
	mu       sync.RWMutex
	requests map[string]*Request
}

func NewStore() *Store {
	return &Store{requests: make(map[string]*Request)}
}

func (s *Store) Put(r *Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests[r.ID] = r
}

func (s *Store) Get(id string) (*Request, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.requests[id]
	if !ok {
		return nil, ErrNotFound
	}
	return r, nil
}

// List 按创建时间升序返回全部申请。
func (s *Store) List() []*Request {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*Request, 0, len(s.requests))
	for _, r := range s.requests {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out
}

// ActiveByUser 返回用户当前处于窗口生效状态的申请。
func (s *Store) ActiveByUser(userID string) []*Request {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []*Request
	for _, r := range s.requests {
		if r.UserID == userID && r.Status == StatusApproved {
			out = append(out, r)
		}
	}
	return out
}
