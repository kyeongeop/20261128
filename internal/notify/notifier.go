package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"identity-console/internal/session"
)

// AppEndpoint describes how to reach an app's session-events webhook.
type AppEndpoint struct {
	AppID       string `json:"app_id"`
	CallbackURL string `json:"callback_url"`
}

// TerminationNotice is the payload pushed to apps when sessions die.
type TerminationNotice struct {
	JobID      string    `json:"job_id"`
	AppID      string    `json:"app_id"`
	SessionIDs []string  `json:"session_ids"`
	Reason     string    `json:"reason"`
	SentAt     time.Time `json:"sent_at"`
}

// Notifier delivers termination notices to app webhooks and persists
// failures into a retry queue file inside the repository.
type Notifier struct {
	mu        sync.Mutex
	client    *http.Client
	endpoints map[string]AppEndpoint
	queuePath string
	queue     []session.RetryItem
	maxTries  int
	backoff   time.Duration
}

// LoadEndpoints reads app webhook definitions from a JSON config file.
func LoadEndpoints(path string) (map[string]AppEndpoint, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var list []AppEndpoint
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, fmt.Errorf("parse app endpoints: %w", err)
	}
	out := make(map[string]AppEndpoint, len(list))
	for _, ep := range list {
		out[ep.AppID] = ep
	}
	return out, nil
}

// NewNotifier creates a notifier whose retry queue lives at queuePath.
func NewNotifier(endpoints map[string]AppEndpoint, queuePath string, maxTries int, backoff time.Duration) (*Notifier, error) {
	n := &Notifier{
		client:    &http.Client{Timeout: 5 * time.Second},
		endpoints: endpoints,
		queuePath: queuePath,
		maxTries:  maxTries,
		backoff:   backoff,
	}
	data, err := os.ReadFile(queuePath)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	case len(data) > 0:
		if err := json.Unmarshal(data, &n.queue); err != nil {
			return nil, fmt.Errorf("load retry queue: %w", err)
		}
	}
	return n, nil
}

func (n *Notifier) persistLocked() error {
	if err := os.MkdirAll(filepath.Dir(n.queuePath), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(n.queue, "", "  ")
	if err != nil {
		return err
	}
	tmp := n.queuePath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, n.queuePath)
}

// NotifyApps pushes the notice to every affected app. Apps that cannot be
// reached are appended to the retry queue and returned as failures.
func (n *Notifier) NotifyApps(ctx context.Context, notice TerminationNotice, appSessionIDs map[string][]string) (notified, failed []string) {
	apps := make([]string, 0, len(appSessionIDs))
	for appID := range appSessionIDs {
		apps = append(apps, appID)
	}
	sort.Strings(apps)
	for _, appID := range apps {
		perApp := notice
		perApp.AppID = appID
		perApp.SessionIDs = appSessionIDs[appID]
		if err := n.deliver(ctx, perApp); err != nil {
			failed = append(failed, appID)
			n.enqueue(perApp, err)
			continue
		}
		notified = append(notified, appID)
	}
	return notified, failed
}

func (n *Notifier) deliver(ctx context.Context, notice TerminationNotice) error {
	ep, ok := n.endpoints[notice.AppID]
	if !ok || ep.CallbackURL == "" {
		return fmt.Errorf("no callback registered for app %q", notice.AppID)
	}
	body, err := json.Marshal(notice)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ep.CallbackURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := n.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("app %q returned status %d", notice.AppID, resp.StatusCode)
	}
	return nil
}

func (n *Notifier) enqueue(notice TerminationNotice, cause error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	id, _ := session.NewID("retry")
	n.queue = append(n.queue, session.RetryItem{
		ID:         id,
		JobID:      notice.JobID,
		AppID:      notice.AppID,
		SessionIDs: notice.SessionIDs,
		Reason:     notice.Reason,
		Attempts:   0,
		LastError:  cause.Error(),
		CreatedAt:  time.Now(),
		NextRetry:  time.Now().Add(n.backoff),
	})
	_ = n.persistLocked()
}

// Queue returns a snapshot of pending retry items.
func (n *Notifier) Queue() []session.RetryItem {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]session.RetryItem, len(n.queue))
	copy(out, n.queue)
	return out
}

// DrainDue retries queued notifications. With force=false only items whose
// backoff has elapsed are attempted; force=true retries everything.
// Delivered items are removed; items that keep failing stay queued with a
// new backoff until maxTries is reached. It returns the remaining queue.
func (n *Notifier) DrainDue(ctx context.Context, now time.Time, force bool) []session.RetryItem {
	n.mu.Lock()
	var due []int
	for i, item := range n.queue {
		if force || !item.NextRetry.After(now) {
			due = append(due, i)
		}
	}
	items := make([]session.RetryItem, len(n.queue))
	copy(items, n.queue)
	n.mu.Unlock()

	for _, idx := range due {
		item := items[idx]
		notice := TerminationNotice{
			JobID:      item.JobID,
			AppID:      item.AppID,
			SessionIDs: item.SessionIDs,
			Reason:     item.Reason,
			SentAt:     now,
		}
		err := n.deliver(ctx, notice)
		n.mu.Lock()
		if err == nil {
			n.removeLocked(item.ID)
		} else {
			for i := range n.queue {
				if n.queue[i].ID == item.ID {
					n.queue[i].Attempts++
					n.queue[i].LastError = err.Error()
					n.queue[i].NextRetry = now.Add(n.backoff * time.Duration(n.queue[i].Attempts+1))
					if n.queue[i].Attempts >= n.maxTries {
						n.queue[i].LastError += " (max retries reached)"
					}
				}
			}
		}
		_ = n.persistLocked()
		n.mu.Unlock()
	}
	return n.Queue()
}

func (n *Notifier) removeLocked(id string) {
	for i, item := range n.queue {
		if item.ID == id {
			n.queue = append(n.queue[:i], n.queue[i+1:]...)
			return
		}
	}
}

// StartRetryWorker periodically drains the retry queue until ctx ends.
func (n *Notifier) StartRetryWorker(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				n.DrainDue(ctx, now, false)
			}
		}
	}()
}
