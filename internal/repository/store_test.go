package repository

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func provenanceFor(artifactDigest, materialDigest, builder string) []byte {
	return []byte(fmt.Sprintf(`{
	  "subject": [{"name": "widget.tar", "digest": {"sha256": "%s"}}],
	  "predicate": {
	    "builder": {"id": "%s"},
	    "materials": [
	      {"uri": "src/widget.go", "digest": {"sha256": "%s"}}
	    ]
	  }
	}`, artifactDigest, builder, materialDigest))
}

func testStore() *Store {
	return NewStoreWithOptions(Options{
		Now: func() time.Time {
			return time.Date(2026, 11, 28, 8, 0, 0, 0, time.UTC)
		},
	})
}

func TestVerifiedPublishEntersStableChannel(t *testing.T) {
	archive := makeArchive(t, map[string]string{"bin/widget": "stable\n"})
	store := testStore()
	info, err := store.Publish(PublishInput{
		Name:       "widget",
		Version:    "1.0.0",
		Actor:      "alice",
		Filename:   "widget.tar",
		Archive:    archive,
		Provenance: provenanceFor(SHA256Hex(archive), testMaterialDigest, "internal-builder"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if info.Channel != ChannelStable {
		t.Fatalf("channel = %s, want stable; verification=%+v", info.Channel, info.Verification)
	}
	if info.Artifact.SHA256 != SHA256Hex(archive) {
		t.Fatalf("artifact digest = %s", info.Artifact.SHA256)
	}
	if info.Provenance.BuilderID != "internal-builder" {
		t.Fatalf("builder = %s", info.Provenance.BuilderID)
	}

	artifact, data, err := store.DownloadStable("widget", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if artifact.SHA256 != SHA256Hex(archive) || string(data) != string(archive) {
		t.Fatal("stable download returned different content")
	}
	if releases := store.StableReleases(); len(releases) != 1 {
		t.Fatalf("stable releases = %+v", releases)
	}
}

func TestArtifactDigestMismatchStaysCandidate(t *testing.T) {
	archive := makeArchive(t, map[string]string{"bin/widget": "candidate\n"})
	store := testStore()
	info, err := store.Publish(PublishInput{
		Name:       "widget",
		Version:    "1.0.0",
		Archive:    archive,
		Provenance: provenanceFor(strings.Repeat("c", 64), testMaterialDigest, "internal-builder"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if info.Channel != ChannelCandidate || info.Verification.Status != StatusFailed {
		t.Fatalf("info = %+v", info)
	}
	if _, _, err := store.DownloadStable("widget", "1.0.0"); ErrorCodeOf(err) != CodeNotStable {
		t.Fatalf("stable download error = %v", err)
	}
	if _, data, err := store.DownloadCandidate("widget", "1.0.0"); err != nil || len(data) == 0 {
		t.Fatalf("candidate download = %v, %d bytes", err, len(data))
	}
	if releases := store.StableReleases(); len(releases) != 0 {
		t.Fatalf("unexpected stable releases = %+v", releases)
	}
}

func TestUntrustedBuilderStaysCandidate(t *testing.T) {
	archive := makeArchive(t, map[string]string{"bin/widget": "untrusted\n"})
	store := testStore()
	info, err := store.Publish(PublishInput{
		Name:       "widget",
		Version:    "1.0.0",
		Archive:    archive,
		Provenance: provenanceFor(SHA256Hex(archive), testMaterialDigest, "someone-else"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if info.Channel != ChannelCandidate {
		t.Fatalf("channel = %s", info.Channel)
	}
	if info.Provenance.BuilderTrusted {
		t.Fatal("untrusted builder was marked trusted")
	}
	if joined := strings.Join(info.Verification.Problems, "\n"); !strings.Contains(joined, "not trusted") {
		t.Fatalf("problems = %v", info.Verification.Problems)
	}
}

func TestMissingProvenanceShowsUnknown(t *testing.T) {
	archive := makeArchive(t, map[string]string{"bin/widget": "missing\n"})
	store := testStore()
	info, err := store.Publish(PublishInput{
		Name:    "widget",
		Version: "1.0.0",
		Archive: archive,
	})
	if err != nil {
		t.Fatal(err)
	}
	if info.Channel != ChannelCandidate || info.Verification.Status != StatusUnverified {
		t.Fatalf("info = %+v", info)
	}
	if info.Provenance.BuilderID != UnknownValue ||
		info.Provenance.ArtifactSHA256 != UnknownValue {
		t.Fatalf("provenance = %+v", info.Provenance)
	}
	if len(info.Provenance.Materials) != 0 {
		t.Fatalf("materials = %+v", info.Provenance.Materials)
	}
}

func TestMissingProvenanceFieldsAreUnknownAndStayCandidate(t *testing.T) {
	archive := makeArchive(t, map[string]string{"bin/widget": "partial\n"})
	store := testStore()
	info, err := store.Publish(PublishInput{
		Name:    "widget",
		Version: "1.0.0",
		Archive: archive,
		Provenance: []byte(fmt.Sprintf(`{
		  "predicate": {"materials": [
		    {"uri": "src/widget.go", "digest": {"sha256": "%s"}}
		  ]}
		}`, testMaterialDigest)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if info.Channel != ChannelCandidate || info.Verification.Status != StatusFailed {
		t.Fatalf("info = %+v", info)
	}
	if info.Provenance.BuilderID != UnknownValue ||
		info.Provenance.ArtifactSHA256 != UnknownValue {
		t.Fatalf("provenance = %+v", info.Provenance)
	}
	joined := strings.Join(info.Verification.Problems, "\n")
	if !strings.Contains(joined, "builder identity is missing") ||
		!strings.Contains(joined, "artifact digest is missing") {
		t.Fatalf("problems = %v", info.Verification.Problems)
	}
}

func TestMaterialContentIsVerifiedWhenSupplied(t *testing.T) {
	archive := makeArchive(t, map[string]string{"bin/widget": "material\n"})
	store := testStore()
	info, err := store.Publish(PublishInput{
		Name:       "widget",
		Version:    "1.0.0",
		Archive:    archive,
		Provenance: provenanceFor(SHA256Hex(archive), SHA256Hex([]byte("source")), "internal-builder"),
		MaterialContents: map[string][]byte{
			"src/widget.go": []byte("source"),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if info.Channel != ChannelStable {
		t.Fatalf("channel = %s, problems=%v", info.Channel, info.Verification.Problems)
	}
	if len(info.Provenance.Materials) != 1 || !info.Provenance.Materials[0].ContentVerified {
		t.Fatalf("materials = %+v", info.Provenance.Materials)
	}
}

func TestMaterialContentMismatchStaysCandidate(t *testing.T) {
	archive := makeArchive(t, map[string]string{"bin/widget": "material\n"})
	store := testStore()
	info, err := store.Publish(PublishInput{
		Name:       "widget",
		Version:    "1.0.0",
		Archive:    archive,
		Provenance: provenanceFor(SHA256Hex(archive), SHA256Hex([]byte("source")), "internal-builder"),
		MaterialContents: map[string][]byte{
			"src/widget.go": []byte("tampered"),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if info.Channel != ChannelCandidate || info.Verification.MaterialsVerified {
		t.Fatalf("info = %+v", info)
	}
	if joined := strings.Join(info.Verification.Problems, "\n"); !strings.Contains(joined, "material digest mismatch") {
		t.Fatalf("problems = %v", info.Verification.Problems)
	}
}

func TestDuplicateVersionIsRejected(t *testing.T) {
	archive := makeArchive(t, map[string]string{"bin/widget": "one\n"})
	store := testStore()
	input := PublishInput{
		Name:       "widget",
		Version:    "1.0.0",
		Archive:    archive,
		Provenance: provenanceFor(SHA256Hex(archive), testMaterialDigest, "internal-builder"),
	}
	if _, err := store.Publish(input); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Publish(input); ErrorCodeOf(err) != CodeAlreadyExists {
		t.Fatalf("duplicate error = %v", err)
	}
}
