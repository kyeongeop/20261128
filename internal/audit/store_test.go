package audit

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func sampleEvent(action, pkg, version, user, client, reqID, releaseID string) Event {
	return Event{
		Time:      time.Now().UTC().Format(time.RFC3339Nano),
		Action:    action,
		Package:   pkg,
		Version:   version,
		User:      user,
		Client:    client,
		RequestID: reqID,
		ReleaseID: releaseID,
		Detail: map[string]any{
			"headers": map[string]any{
				"Authorization": "Bearer abc",
				"X-Api-Key":     "k-123",
				"X-Trace":       "ok",
			},
			"password": "p@ss",
			"note":     "visible",
		},
	}
}

func seedStore(t *testing.T) *Store {
	t.Helper()
	store, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	events := []Event{
		sampleEvent(ActionUpload, "widget", "1.0.0", "alice", "cli/1.0", "req-1", "rel-1"),
		sampleEvent(ActionSign, "widget", "1.0.0", "alice", "cli/1.0", "req-2", "rel-1"),
		sampleEvent(ActionQuarantine, "widget", "1.0.0", "bob", "web/2.0", "req-3", "rel-1"),
		sampleEvent(ActionDownload, "widget", "1.0.0", "bob", "cli/1.0", "req-4", "rel-1"),
		sampleEvent(ActionUpload, "gadget", "2.0.0", "carol", "ci/3.0", "req-5", "rel-2"),
	}
	for _, event := range events {
		if _, err := store.Append(event); err != nil {
			t.Fatalf("append: %v", err)
		}
	}
	return store
}

func TestCombinedFilterIsANDAcrossFields(t *testing.T) {
	store := seedStore(t)

	events := store.All(Filter{
		Packages: []string{"widget"},
		Versions: []string{"1.0.0"},
		Users:    []string{"alice"},
		Actions:  []string{ActionUpload, ActionSign},
		Clients:  []string{"cli/1.0"},
	})
	if len(events) != 2 {
		t.Fatalf("expected 2 events, got %d", len(events))
	}
	for _, event := range events {
		if event.Package != "widget" || event.User != "alice" {
			t.Fatalf("filter leaked unrelated event: %+v", event)
		}
	}
}

func TestRequestAndReleaseFilters(t *testing.T) {
	store := seedStore(t)

	if got := store.All(Filter{RequestID: "req-3"}); len(got) != 1 || got[0].Action != ActionQuarantine {
		t.Fatalf("requestId filter failed: %+v", got)
	}
	release := store.All(Filter{ReleaseID: "rel-1"})
	if len(release) != 4 {
		t.Fatalf("expected 4 rel-1 events, got %d", len(release))
	}
}

func TestTimeRangeFilter(t *testing.T) {
	store := seedStore(t)
	now := time.Now().UTC()
	events := store.All(Filter{From: now.Add(-time.Minute), To: now.Add(time.Minute)})
	if len(events) != 5 {
		t.Fatalf("expected all 5 in range, got %d", len(events))
	}
	if got := store.All(Filter{From: now.Add(time.Hour)}); len(got) != 0 {
		t.Fatalf("future range must be empty, got %d", len(got))
	}
}

func TestSearchPreservesOrderAndPaginates(t *testing.T) {
	store := seedStore(t)

	first, next, hasMore := store.Search(Filter{}, 0, 2)
	if len(first) != 2 || !hasMore || next != first[1].Seq {
		t.Fatalf("first page wrong: %+v next=%d more=%v", first, next, hasMore)
	}
	if first[0].Seq >= first[1].Seq {
		t.Fatal("page not in append order")
	}
	second, _, stillMore := store.Search(Filter{}, next, 2)
	if len(second) != 2 || !stillMore || second[0].Seq != next+1 {
		t.Fatalf("second page wrong: %+v", second)
	}
}

func TestExpandReleaseKeepsFullChainInOrder(t *testing.T) {
	store := seedStore(t)
	events, err := store.ExpandRelease("rel-1")
	if err != nil {
		t.Fatalf("expand: %v", err)
	}
	want := []string{ActionUpload, ActionSign, ActionQuarantine, ActionDownload}
	if len(events) != len(want) {
		t.Fatalf("expected %d chain events, got %d", len(want), len(events))
	}
	for i, action := range want {
		if events[i].Action != action || events[i].Seq < events[0].Seq {
			t.Fatalf("chain order broken at %d: %+v", i, events)
		}
	}
	if _, err := store.ExpandRelease(" "); err == nil {
		t.Fatal("empty release id must error")
	}
}

func TestRedactionHidesSecretClassFields(t *testing.T) {
	store := seedStore(t)
	events := store.All(Filter{RequestID: "req-1"})
	detail := events[0].Detail

	if detail["password"] != RedactedMarker {
		t.Fatalf("password not redacted: %v", detail["password"])
	}
	headers := detail["headers"].(map[string]any)
	if headers["Authorization"] != RedactedMarker || headers["X-Api-Key"] != RedactedMarker {
		t.Fatalf("secret headers not redacted: %+v", headers)
	}
	if headers["X-Trace"] != "ok" || detail["note"] != "visible" {
		t.Fatal("non-secret fields must remain visible")
	}

	raw, err := os.ReadFile(filepath.Join(store.path))
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	if !strings.Contains(string(raw), "Bearer abc") {
		t.Fatal("on-disk log must retain the original secret")
	}
}

func TestPersistenceAcrossReopen(t *testing.T) {
	dir := t.TempDir()
	store, err := Open(dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if _, err := store.Append(sampleEvent(ActionUpload, "x", "1", "u", "c", "r", "rel")); err != nil {
		t.Fatalf("append: %v", err)
	}

	reopened, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if reopened.Len() != 1 || reopened.lastSeq != 1 {
		t.Fatalf("reload failed: len=%d seq=%d", reopened.Len(), reopened.lastSeq)
	}
	if _, err := reopened.Append(sampleEvent(ActionDownload, "x", "1", "u", "c", "r2", "rel")); err != nil {
		t.Fatalf("append after reopen: %v", err)
	}
	if reopened.lastSeq != 2 {
		t.Fatalf("sequence must continue after reload, got %d", reopened.lastSeq)
	}
}

func TestNDJSONAndTarExportAreRedactedAndOrdered(t *testing.T) {
	store := seedStore(t)
	events := store.All(Filter{ReleaseID: "rel-1"})

	var ndjson bytes.Buffer
	if err := WriteNDJSON(&ndjson, events); err != nil {
		t.Fatalf("ndjson: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(ndjson.String()), "\n")
	if len(lines) != len(events) {
		t.Fatalf("ndjson line count %d != %d", len(lines), len(events))
	}
	if strings.Contains(ndjson.String(), "Bearer abc") || strings.Contains(ndjson.String(), "p@ss") {
		t.Fatal("export must not contain raw secrets")
	}

	var tarBuf bytes.Buffer
	if err := ExportTar(&tarBuf, events, time.Now()); err != nil {
		t.Fatalf("tar export: %v", err)
	}
	reader := tar.NewReader(&tarBuf)
	files := map[string]bool{}
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("read tar: %v", err)
		}
		files[header.Name] = true
		if header.Name == "events.ndjson" {
			body, _ := io.ReadAll(reader)
			if strings.Contains(string(body), "Bearer abc") {
				t.Fatal("tar events must be redacted")
			}
		}
	}
	if !files["events.ndjson"] || !files["manifest.json"] {
		t.Fatalf("tar missing files: %+v", files)
	}

	var first Event
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatalf("decode first export row: %v", err)
	}
	if first.Action != ActionUpload {
		t.Fatalf("export order changed, first=%s", first.Action)
	}
}
