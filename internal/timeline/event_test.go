package timeline

import (
	"errors"
	"testing"
	"time"
)

func sampleInput() EventInput {
	return EventInput{
		FileID:     "file_1",
		Action:     ActionDownloaded,
		ActorID:    "user_42",
		OccurredAt: time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC),
		VersionID:  "file_1_v2",
		Detail:     "web client",
	}
}

func TestDedupKeyStableAcrossReports(t *testing.T) {
	in := sampleInput()
	again := sampleInput()

	if got, want := DedupKey(in), DedupKey(again); got != want {
		t.Fatalf("identical reports got different keys: %q vs %q", got, want)
	}
	if got := DedupKey(in); len(got) != len("h:")+64 {
		t.Fatalf("hash key has unexpected shape: %q", got)
	}
}

func TestDedupKeyChangesWhenIdentityChanges(t *testing.T) {
	base := sampleInput()
	cases := map[string]func(EventInput) EventInput{
		"actor":  func(in EventInput) EventInput { in.ActorID = "user_99"; return in },
		"action": func(in EventInput) EventInput { in.Action = ActionPreviewed; return in },
		"time": func(in EventInput) EventInput {
			in.OccurredAt = in.OccurredAt.Add(time.Second)
			return in
		},
		"detail": func(in EventInput) EventInput { in.Detail = "mobile"; return in },
	}
	original := DedupKey(base)
	for name, mutate := range cases {
		if DedupKey(mutate(sampleInput())) == original {
			t.Errorf("key did not change when %s changed", name)
		}
	}
}

func TestDedupKeyPrefersClientID(t *testing.T) {
	in := sampleInput()
	in.ClientID = "report-abc"
	other := sampleInput()
	other.ClientID = "report-abc"
	other.Detail = "totally different payload"

	if got, want := DedupKey(in), DedupKey(other); got != want || got != "cid:report-abc" {
		t.Fatalf("client id should dominate, got %q and %q", got, want)
	}
}

func TestValidateRequiresPerActionFields(t *testing.T) {
	in := sampleInput()
	in.Action = ActionMoved
	in.ToPath = ""
	if err := in.Validate(); err == nil {
		t.Fatal("moved event without to_path should be invalid")
	}

	in.ToPath = "/teams/design/brief.pdf"
	in.Action = ActionAuthorized
	in.TargetUser = ""
	if err := in.Validate(); err == nil {
		t.Fatal("authorized event without target_user should be invalid")
	}

	good := sampleInput()
	if err := good.Validate(); err != nil {
		t.Fatalf("valid input rejected: %v", err)
	}

	bad := sampleInput()
	bad.Action = Action("hacked")
	if !errors.Is(bad.Validate(), ErrBadAction) {
		t.Fatal("unknown action should return ErrBadAction")
	}
}
