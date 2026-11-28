package slo

import (
	"context"
	"time"
)

type PullEvent struct {
	Token     string      `json:"logout_token"`
	Event     LogoutEvent `json:"event"`
	AttemptNo int         `json:"attempt_no"`
}

func (m *Manager) PullEvents(appID string) ([]PullEvent, error) {
	if _, ok := m.store.GetApp(appID); !ok {
		return nil, ErrAppNotFound
	}
	refs := m.store.ListPending()
	out := make([]PullEvent, 0)
	for _, ref := range refs {
		if ref.App.ID != appID {
			continue
		}
		claims := LogoutClaims{
			Issuer:    m.cfg.Issuer,
			Audience:  appID,
			Subject:   ref.Event.UserID,
			SessionID: ref.Event.SessionID,
			JWTID:     ref.Event.ID,
			IssuedAt:  ref.Event.IssuedAt.Unix(),
		}
		token, err := SignToken(claims, ref.App.Secret)
		if err != nil {
			return nil, err
		}
		out = append(out, PullEvent{
			Token:     token,
			Event:     ref.Event,
			AttemptNo: len(ref.Delivery.Attempts) + 1,
		})
	}
	return out, nil
}

func (m *Manager) Ack(appID, eventID string, channel string) (Delivery, error) {
	delivery, ok := m.store.GetDelivery(eventID, appID)
	if !ok {
		return Delivery{}, ErrEventNotFound
	}
	if delivery.State == DeliveryAcked {
		return delivery, nil
	}
	m.store.AddAttempt(eventID, appID, Attempt{
		At: m.cfg.Now().UTC(), Channel: channel, Success: true, Status: httpStatusOK,
	})
	delivery, _ = m.store.MarkAcked(eventID, appID, m.cfg.Now().UTC())
	return delivery, nil
}

func (m *Manager) EventStatus(eventID string) (EventStatus, error) {
	evt, ok := m.store.GetEvent(eventID)
	if !ok {
		return EventStatus{}, ErrEventNotFound
	}
	return EventStatus{
		Event:      evt,
		Deliveries: m.store.ListEventDeliveries(eventID),
	}, nil
}

func (m *Manager) RunRetryLoop(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 10 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.RetryPending()
		}
	}
}
