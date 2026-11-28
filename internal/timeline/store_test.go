package timeline

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := NewStore(filepath.Join(t.TempDir(), "store.json"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	return s
}

func seedFile(t *testing.T, s *Store) (FileMeta, time.Time) {
	t.Helper()
	at := time.Date(2026, 11, 28, 8, 0, 0, 0, time.UTC)
	meta, _, err := s.CreateFile("brief.pdf", "/teams/design/brief.pdf", "user_owner", at)
	if err != nil {
		t.Fatalf("CreateFile: %v", err)
	}
	return meta, at
}

func TestCreateFileSeedsCreatedEventAndVersion(t *testing.T) {
	s := newTestStore(t)
	meta, at := seedFile(t, s)

	events, err := s.Timeline(meta.ID, Filter{})
	if err != nil {
		t.Fatalf("Timeline: %v", err)
	}
	if len(events) != 1 || events[0].Action != ActionCreated {
		t.Fatalf("expected single created event, got %+v", events)
	}
	versions, err := s.Versions(meta.ID)
	if err != nil || len(versions) != 1 || versions[0].ID != events[0].VersionID {
		t.Fatalf("created event should point at v1, versions=%+v err=%v", versions, err)
	}
	if !events[0].OccurredAt.Equal(at) {
		t.Fatal("event timestamp should be persisted in UTC")
	}
}

func TestIngestDeduplicatesRepeatedReports(t *testing.T) {
	s := newTestStore(t)
	meta, _ := seedFile(t, s)
	in := EventInput{
		FileID:     meta.ID,
		Action:     ActionDownloaded,
		ActorID:    "user_7",
		OccurredAt: time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC),
	}
	first, err := s.Ingest(in)
	if err != nil || first.Duplicate {
		t.Fatalf("first ingest failed: %+v err=%v", first, err)
	}
	second, err := s.Ingest(in)
	if err != nil {
		t.Fatalf("duplicate ingest errored: %v", err)
	}
	if !second.Duplicate || second.Event.Key != first.Event.Key {
		t.Fatalf("duplicate should return original event, got %+v", second)
	}

	events, _ := s.Timeline(meta.ID, Filter{})
	if len(events) != 2 {
		t.Fatalf("duplicate report must not add an entry, got %d events", len(events))
	}
}

func TestDeleteTombstoneBlocksResurrection(t *testing.T) {
	s := newTestStore(t)
	meta, _ := seedFile(t, s)
	in := EventInput{
		FileID:     meta.ID,
		Action:     ActionPreviewed,
		ActorID:    "user_7",
		OccurredAt: time.Date(2026, 11, 28, 11, 0, 0, 0, time.UTC),
	}
	res, err := s.Ingest(in)
	if err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	if err := s.DeleteEvent(res.Event.Key); err != nil {
		t.Fatalf("DeleteEvent: %v", err)
	}

	events, _ := s.Timeline(meta.ID, Filter{})
	if len(events) != 1 {
		t.Fatalf("deleted event should disappear, got %d", len(events))
	}
	if _, err := s.Ingest(in); !errors.Is(err, ErrEventTombstoned) {
		t.Fatalf("re-report of deleted event should be tombstoned, got %v", err)
	}
	if err := s.DeleteEvent(res.Event.Key); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleting again should be ErrNotFound, got %v", err)
	}
}

func TestTimelineFiltersAndOrdering(t *testing.T) {
	s := newTestStore(t)
	meta, _ := seedFile(t, s)
	base := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	inputs := []EventInput{
		{FileID: meta.ID, Action: ActionAuthorized, ActorID: "user_owner", TargetUser: "user_7", OccurredAt: base},
		{FileID: meta.ID, Action: ActionPreviewed, ActorID: "user_7", OccurredAt: base.Add(time.Minute)},
		{FileID: meta.ID, Action: ActionDownloaded, ActorID: "user_7", OccurredAt: base.Add(2 * time.Minute)},
		{FileID: meta.ID, Action: ActionMoved, ActorID: "user_owner", FromPath: "/a", ToPath: "/b", OccurredAt: base.Add(3 * time.Minute)},
		{FileID: meta.ID, Action: ActionRevoked, ActorID: "user_owner", TargetUser: "user_7", OccurredAt: base.Add(4 * time.Minute)},
	}
	for _, in := range inputs {
		if _, err := s.Ingest(in); err != nil {
			t.Fatalf("Ingest %s: %v", in.Action, err)
		}
	}

	all, _ := s.Timeline(meta.ID, Filter{})
	if len(all) != 6 || all[0].Action != ActionRevoked {
		t.Fatalf("expected 6 events newest-first, got %+v", all)
	}

	byUser, _ := s.Timeline(meta.ID, Filter{ActorID: "user_7"})
	if len(byUser) != 2 {
		t.Fatalf("user_7 filter expected 2 events, got %d", len(byUser))
	}

	byAction, _ := s.Timeline(meta.ID, Filter{Action: ActionMoved})
	if len(byAction) != 1 || byAction[0].ToPath != "/b" {
		t.Fatalf("action filter failed: %+v", byAction)
	}

	window, _ := s.Timeline(meta.ID, Filter{
		From: base.Add(30 * time.Second),
		To:   base.Add(2*time.Minute + 30*time.Second),
	})
	if len(window) != 2 {
		t.Fatalf("time window expected 2 events, got %d", len(window))
	}
}

func TestVersionReferenceMustExist(t *testing.T) {
	s := newTestStore(t)
	meta, _ := seedFile(t, s)
	in := EventInput{
		FileID:     meta.ID,
		Action:     ActionDownloaded,
		ActorID:    "user_7",
		OccurredAt: time.Now().UTC(),
		VersionID:  meta.ID + "_v99",
	}
	if _, err := s.Ingest(in); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown version should fail with ErrNotFound, got %v", err)
	}

	version, err := s.AddVersion(meta.ID, "edited", time.Now().UTC())
	if err != nil {
		t.Fatalf("AddVersion: %v", err)
	}
	in.VersionID = version.ID
	if _, err := s.Ingest(in); err != nil {
		t.Fatalf("event referencing real version failed: %v", err)
	}
}

func TestPersistenceSurvivesReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	s, err := NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	meta, _, _ := s.CreateFile("x.doc", "/x.doc", "owner", time.Now().UTC())
	in := EventInput{
		FileID:     meta.ID,
		Action:     ActionDownloaded,
		ActorID:    "user_7",
		OccurredAt: time.Date(2026, 11, 28, 14, 0, 0, 0, time.UTC),
	}
	res, _ := s.Ingest(in)
	if err := s.DeleteEvent(res.Event.Key); err != nil {
		t.Fatal(err)
	}

	reopened, err := NewStore(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	events, err := reopened.Timeline(meta.ID, Filter{})
	if err != nil || len(events) != 1 {
		t.Fatalf("after reopen expected only created event, got %+v err=%v", events, err)
	}
	if _, err := reopened.Ingest(in); !errors.Is(err, ErrEventTombstoned) {
		t.Fatalf("tombstone should survive reopen, got %v", err)
	}
	versions, _ := reopened.Versions(meta.ID)
	if len(versions) != 1 {
		t.Fatalf("versions should survive reopen, got %+v", versions)
	}
}

func TestTimelineUnknownFile(t *testing.T) {
	s := newTestStore(t)
	if _, err := s.Timeline("file_missing", Filter{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}
