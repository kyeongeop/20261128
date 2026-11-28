package terminate

import (
	"context"
	"encoding/json"
	"errors"
	"identity-console/internal/notify"
	"identity-console/internal/session"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// Service orchestrates bulk session termination: store update, connection
// teardown, app notification and job bookkeeping.
type Service struct {
	mu     sync.Mutex
	store  *session.Store
	conns  *session.ConnectionRegistry
	notify *notify.Notifier
	jobDir string
	jobs   map[string]session.TerminationJob
}

// NewService loads previously recorded jobs from the data directory.
func NewService(store *session.Store, conns *session.ConnectionRegistry, notifier *notify.Notifier, dataDir string) (*Service, error) {
	s := &Service{store: store, conns: conns, notify: notifier, jobDir: dataDir, jobs: map[string]session.TerminationJob{}}
	data, err := os.ReadFile(s.jobsPath())
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	case len(data) > 0:
		if err := json.Unmarshal(data, &s.jobs); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (s *Service) jobsPath() string { return filepath.Join(s.jobDir, "terminations.json") }

func (s *Service) persistJobsLocked() error {
	data, err := json.MarshalIndent(s.jobs, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.jobsPath() + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.jobsPath())
}

// Preview returns the active sessions a filter would terminate.
func (s *Service) Preview(filter session.TerminationFilter) []session.Session {
	return s.store.Match(filter)
}

// Terminate executes a bulk termination job synchronously and returns the
// recorded job, including the apps that could not be notified.
func (s *Service) Terminate(ctx context.Context, filter session.TerminationFilter, reason, requestedBy string) (session.TerminationJob, error) {
	matched := s.store.Match(filter)
	jobID, err := session.NewID("job")
	if err != nil {
		return session.TerminationJob{}, err
	}
	now := time.Now()

	ids := make([]string, 0, len(matched))
	for _, sess := range matched {
		ids = append(ids, sess.ID)
	}
	terminated := s.store.TerminateMany(ids, jobID, now)

	// Drop live connections immediately so in-flight requests stop.
	for _, sess := range terminated {
		s.conns.CloseSession(sess.ID)
	}

	appSessionIDs := map[string][]string{}
	for _, sess := range terminated {
		appSessionIDs[sess.AppID] = append(appSessionIDs[sess.AppID], sess.ID)
	}
	notice := notify.TerminationNotice{JobID: jobID, Reason: reason, SentAt: now}
	notified, failed := s.notify.NotifyApps(ctx, notice, appSessionIDs)

	job := session.TerminationJob{
		ID:             jobID,
		Filter:         filter,
		Reason:         reason,
		RequestedBy:    requestedBy,
		CreatedAt:      now,
		TerminatedIDs:  ids,
		AffectedApps:   sortedKeys(appSessionIDs),
		NotifiedApps:   notified,
		UnnotifiedApps: failed,
	}
	s.mu.Lock()
	s.jobs[jobID] = job
	err = s.persistJobsLocked()
	s.mu.Unlock()
	return job, err
}

// Job returns a recorded termination job.
func (s *Service) Job(id string) (session.TerminationJob, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	job, ok := s.jobs[id]
	return job, ok
}

// Jobs lists all recorded jobs, newest first.
func (s *Service) Jobs() []session.TerminationJob {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]session.TerminationJob, 0, len(s.jobs))
	for _, job := range s.jobs {
		out = append(out, job)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

func sortedKeys(m map[string][]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
