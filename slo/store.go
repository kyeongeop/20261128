package slo

import (
	"sync"
	"time"
)

type Store interface {
	CreateApp(app AppConfig) error
	UpdateApp(app AppConfig)
	GetApp(id string) (AppConfig, bool)
	ListApps() []AppConfig

	RegisterSession(sessionID, userID string, appIDs []string)
	SessionApps(sessionID string) []string
	SessionUser(sessionID string) (string, bool)

	CreateEvent(evt LogoutEvent) bool
	GetEvent(id string) (LogoutEvent, bool)
	CreateDelivery(evtID, appID string) (Delivery, bool)
	GetDelivery(evtID, appID string) (Delivery, bool)
	AddAttempt(evtID, appID string, att Attempt) Delivery
	MarkAcked(evtID, appID string, at time.Time) (Delivery, bool)
	ListPending() []PendingRef
	ListEventDeliveries(evtID string) []Delivery
}

type MemoryStore struct {
	mu sync.Mutex

	apps       map[string]AppConfig
	sessionApp map[string][]string
	sessionUsr map[string]string
	events     map[string]LogoutEvent
	deliveries map[string]map[string]*Delivery
	eventOrder []string
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		apps:       make(map[string]AppConfig),
		sessionApp: make(map[string][]string),
		sessionUsr: make(map[string]string),
		events:     make(map[string]LogoutEvent),
		deliveries: make(map[string]map[string]*Delivery),
	}
}

func (s *MemoryStore) CreateApp(app AppConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.apps[app.ID]; ok {
		return ErrAppExists
	}
	s.apps[app.ID] = app
	return nil
}

func (s *MemoryStore) GetApp(id string) (AppConfig, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	app, ok := s.apps[id]
	return app, ok
}

func (s *MemoryStore) UpdateApp(app AppConfig) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.apps[app.ID] = app
}

func (s *MemoryStore) ListApps() []AppConfig {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]AppConfig, 0, len(s.apps))
	for _, app := range s.apps {
		out = append(out, app)
	}
	return out
}

func (s *MemoryStore) RegisterSession(sessionID, userID string, appIDs []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessionUsr[sessionID] = userID
	s.sessionApp[sessionID] = append([]string(nil), appIDs...)
}

func (s *MemoryStore) SessionApps(sessionID string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.sessionApp[sessionID]...)
}

func (s *MemoryStore) SessionUser(sessionID string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	userID, ok := s.sessionUsr[sessionID]
	return userID, ok
}

func (s *MemoryStore) CreateEvent(evt LogoutEvent) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.events[evt.ID]; ok {
		return false
	}
	s.events[evt.ID] = evt
	s.deliveries[evt.ID] = make(map[string]*Delivery)
	s.eventOrder = append(s.eventOrder, evt.ID)
	return true
}

func (s *MemoryStore) GetEvent(id string) (LogoutEvent, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	evt, ok := s.events[id]
	return evt, ok
}

func (s *MemoryStore) CreateDelivery(evtID, appID string) (Delivery, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	appMap, ok := s.deliveries[evtID]
	if !ok {
		return Delivery{}, false
	}
	if _, exists := appMap[appID]; exists {
		return *appMap[appID], false
	}
	d := &Delivery{
		EventID:  evtID,
		AppID:    appID,
		State:    DeliveryPending,
		Attempts: []Attempt{},
	}
	appMap[appID] = d
	return *d, true
}

func (s *MemoryStore) GetDelivery(evtID, appID string) (Delivery, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	appMap, ok := s.deliveries[evtID]
	if !ok {
		return Delivery{}, false
	}
	d, ok := appMap[appID]
	if !ok {
		return Delivery{}, false
	}
	return cloneDelivery(d), true
}

func (s *MemoryStore) AddAttempt(evtID, appID string, att Attempt) Delivery {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.deliveries[evtID][appID]
	d.Attempts = append(d.Attempts, att)
	return cloneDelivery(d)
}

func (s *MemoryStore) MarkAcked(evtID, appID string, at time.Time) (Delivery, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	appMap, ok := s.deliveries[evtID]
	if !ok {
		return Delivery{}, false
	}
	d, ok := appMap[appID]
	if !ok {
		return Delivery{}, false
	}
	ackedAt := at
	d.State = DeliveryAcked
	d.AckedAt = &ackedAt
	return cloneDelivery(d), true
}

func (s *MemoryStore) ListPending() []PendingRef {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []PendingRef
	for _, evtID := range s.eventOrder {
		evt := s.events[evtID]
		for appID, d := range s.deliveries[evtID] {
			if d.State != DeliveryPending {
				continue
			}
			app, ok := s.apps[appID]
			if !ok {
				continue
			}
			out = append(out, PendingRef{
				Event:    evt,
				App:      app,
				Delivery: cloneDelivery(d),
			})
		}
	}
	return out
}

func (s *MemoryStore) ListEventDeliveries(evtID string) []Delivery {
	s.mu.Lock()
	defer s.mu.Unlock()
	appMap, ok := s.deliveries[evtID]
	if !ok {
		return nil
	}
	out := make([]Delivery, 0, len(appMap))
	for _, d := range appMap {
		out = append(out, cloneDelivery(d))
	}
	return out
}

func cloneDelivery(d *Delivery) Delivery {
	cp := *d
	cp.Attempts = append([]Attempt(nil), d.Attempts...)
	if d.AckedAt != nil {
		t := *d.AckedAt
		cp.AckedAt = &t
	}
	return cp
}
