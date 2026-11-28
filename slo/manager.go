package slo

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

const (
	defaultHTTPTimeout = 3 * time.Second
	defaultMaxAttempts = 5
	defaultClockLeeway = 60 * time.Second
)

type ManagerConfig struct {
	Issuer      string
	HTTPTimeout time.Duration
	MaxAttempts int
	Client      *http.Client
	Now         func() time.Time
}

type Manager struct {
	store  Store
	cfg    ManagerConfig
	client *http.Client
}

func NewManager(store Store, cfg ManagerConfig) *Manager {
	if cfg.HTTPTimeout <= 0 {
		cfg.HTTPTimeout = defaultHTTPTimeout
	}
	if cfg.MaxAttempts <= 0 {
		cfg.MaxAttempts = defaultMaxAttempts
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	client := cfg.Client
	if client == nil {
		client = &http.Client{Timeout: cfg.HTTPTimeout}
	}
	return &Manager{store: store, cfg: cfg, client: client}
}

func (m *Manager) InitiateLogout(sessionID string) (EventStatus, error) {
	userID, ok := m.store.SessionUser(sessionID)
	if !ok {
		return EventStatus{}, ErrSessionUnknown
	}
	appIDs := m.store.SessionApps(sessionID)

	evt := LogoutEvent{
		ID:        NewID(),
		UserID:    userID,
		SessionID: sessionID,
		IssuedAt:  m.cfg.Now().UTC(),
	}
	if !m.store.CreateEvent(evt) {
		return EventStatus{}, fmt.Errorf("slo: event %s already exists", evt.ID)
	}

	status := EventStatus{Event: evt, Deliveries: make([]Delivery, 0, len(appIDs))}
	for _, appID := range appIDs {
		delivery, created := m.store.CreateDelivery(evt.ID, appID)
		if !created {
			delivery, _ = m.store.GetDelivery(evt.ID, appID)
		}
		app, ok := m.store.GetApp(appID)
		if !ok {
			status.Deliveries = append(status.Deliveries, delivery)
			continue
		}
		delivery = m.deliver(evt, app, ChannelPush)
		status.Deliveries = append(status.Deliveries, delivery)
	}
	return status, nil
}

func (m *Manager) RetryPending() []Delivery {
	refs := m.store.ListPending()
	results := make([]Delivery, 0, len(refs))
	for _, ref := range refs {
		if len(ref.Delivery.Attempts) >= m.cfg.MaxAttempts {
			results = append(results, ref.Delivery)
			continue
		}
		results = append(results, m.deliver(ref.Event, ref.App, ChannelPush))
	}
	return results
}

func (m *Manager) deliver(evt LogoutEvent, app AppConfig, channel string) Delivery {
	claims := LogoutClaims{
		Issuer:    m.cfg.Issuer,
		Audience:  app.ID,
		Subject:   evt.UserID,
		SessionID: evt.SessionID,
		JWTID:     evt.ID,
		IssuedAt:  evt.IssuedAt.Unix(),
	}
	token, err := SignToken(claims, app.Secret)
	if err != nil {
		return m.store.AddAttempt(evt.ID, app.ID, Attempt{
			At: m.cfg.Now().UTC(), Channel: channel, Success: false, Error: err.Error(),
		})
	}

	body, err := json.Marshal(map[string]string{"logout_token": token})
	if err != nil {
		return m.store.AddAttempt(evt.ID, app.ID, Attempt{
			At: m.cfg.Now().UTC(), Channel: channel, Success: false, Error: err.Error(),
		})
	}

	ctx, cancel := context.WithTimeout(context.Background(), m.cfg.HTTPTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, app.LogoutURL, bytes.NewReader(body))
	if err != nil {
		return m.store.AddAttempt(evt.ID, app.ID, Attempt{
			At: m.cfg.Now().UTC(), Channel: channel, Success: false, Error: err.Error(),
		})
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := m.client.Do(req)
	if err != nil {
		return m.store.AddAttempt(evt.ID, app.ID, Attempt{
			At: m.cfg.Now().UTC(), Channel: channel, Success: false, Error: err.Error(),
		})
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		delivery := m.store.AddAttempt(evt.ID, app.ID, Attempt{
			At: m.cfg.Now().UTC(), Channel: channel, Success: true, Status: resp.StatusCode,
		})
		delivery, _ = m.store.MarkAcked(evt.ID, app.ID, m.cfg.Now().UTC())
		return delivery
	}
	return m.store.AddAttempt(evt.ID, app.ID, Attempt{
		At: m.cfg.Now().UTC(), Channel: channel, Success: false, Status: resp.StatusCode,
		Error: fmt.Sprintf("app responded with status %d", resp.StatusCode),
	})
}
