package repository

import (
	"fmt"
	"strings"
	"testing"
)

const (
	testMaterialDigest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testArtifactDigest = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func TestParseProvenanceSLSAStatement(t *testing.T) {
	data := []byte(fmt.Sprintf(`{
	  "subject": [{"name": "widget.tar", "digest": {"sha256": "%s"}}],
	  "predicateType": "https://slsa.dev/provenance/v1",
	  "predicate": {
	    "builder": {"id": "internal-builder"},
	    "materials": [
	      {"uri": "git+https://git.internal/widget@abc", "digest": {"sha256": "%s"}}
	    ]
	  }
	}`, testArtifactDigest, testMaterialDigest))

	provenance, err := ParseProvenance(data)
	if err != nil {
		t.Fatal(err)
	}
	if !provenance.Present || provenance.Invalid {
		t.Fatalf("unexpected provenance state: %+v", provenance)
	}
	if provenance.BuilderID != "internal-builder" {
		t.Fatalf("builder = %q", provenance.BuilderID)
	}
	if provenance.ArtifactSHA256 != testArtifactDigest {
		t.Fatalf("artifact digest = %q", provenance.ArtifactSHA256)
	}
	if provenance.SubjectName != "widget.tar" {
		t.Fatalf("subject name = %q", provenance.SubjectName)
	}
	if len(provenance.Materials) != 1 || provenance.Materials[0].SHA256 != testMaterialDigest {
		t.Fatalf("materials = %+v", provenance.Materials)
	}
	if len(provenance.MissingFields) != 0 {
		t.Fatalf("missing fields = %v", provenance.MissingFields)
	}
}

func TestParseProvenanceCompactShape(t *testing.T) {
	data := []byte(fmt.Sprintf(`{
	  "builderId": "internal-builder",
	  "artifactDigest": "sha256:%s",
	  "materials": {"src/widget.go": "SHA256:%s"}
	}`, strings.ToUpper(testArtifactDigest), strings.ToUpper(testMaterialDigest)))

	provenance, err := ParseProvenance(data)
	if err != nil {
		t.Fatal(err)
	}
	if provenance.ArtifactSHA256 != testArtifactDigest {
		t.Fatalf("artifact digest = %q", provenance.ArtifactSHA256)
	}
	if len(provenance.Materials) != 1 {
		t.Fatalf("materials = %+v", provenance.Materials)
	}
	if provenance.Materials[0].URI != "src/widget.go" ||
		provenance.Materials[0].SHA256 != testMaterialDigest {
		t.Fatalf("material = %+v", provenance.Materials[0])
	}
}

func TestParseProvenanceMissingFieldsAreUnknown(t *testing.T) {
	provenance, err := ParseProvenance([]byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if provenance.BuilderID != "" || provenance.ArtifactSHA256 != "" {
		t.Fatalf("expected empty optional fields: %+v", provenance)
	}
	joined := strings.Join(provenance.MissingFields, ",")
	for _, field := range []string{"builder_id", "materials", "artifact_sha256"} {
		if !strings.Contains(joined, field) {
			t.Fatalf("missing fields %q does not contain %q", joined, field)
		}
	}
}

func TestParseProvenanceInvalidJSON(t *testing.T) {
	provenance, err := ParseProvenance([]byte(`{"builder":`))
	if err != nil {
		t.Fatal(err)
	}
	if !provenance.Invalid || provenance.ParseError == "" {
		t.Fatalf("expected invalid provenance: %+v", provenance)
	}
}

func TestVerifierAcceptsTrustedBuilder(t *testing.T) {
	artifact := ArtifactEvidence{SHA256: testArtifactDigest}
	provenance := Provenance{
		Present:        true,
		BuilderID:      "internal-builder",
		ArtifactSHA256: testArtifactDigest,
		Materials: []provenanceMaterial{{
			URI:         "src/widget.go",
			SHA256:      testMaterialDigest,
			DigestValid: true,
		}},
	}
	summary, verification := NewVerifier(nil).Verify(VerifyInput{
		Artifact:   artifact,
		Provenance: provenance,
	})
	if verification.Status != StatusVerified || verification.Channel != ChannelStable {
		t.Fatalf("verification = %+v", verification)
	}
	if !summary.BuilderTrusted || !verification.BuilderVerified ||
		!verification.MaterialsVerified || !verification.ArtifactVerified {
		t.Fatalf("summary = %+v, verification = %+v", summary, verification)
	}
}

func TestVerifierRejectsUntrustedBuilderAndArtifactMismatch(t *testing.T) {
	provenance := Provenance{
		Present:        true,
		BuilderID:      "untrusted-builder",
		ArtifactSHA256: testArtifactDigest,
		Materials: []provenanceMaterial{{
			URI:         "src/widget.go",
			SHA256:      testMaterialDigest,
			DigestValid: true,
		}},
	}
	_, verification := NewVerifier(nil).Verify(VerifyInput{
		Artifact:   ArtifactEvidence{SHA256: strings.Repeat("c", 64)},
		Provenance: provenance,
	})
	if verification.Status != StatusFailed || verification.Channel != ChannelCandidate {
		t.Fatalf("verification = %+v", verification)
	}
	joined := strings.Join(verification.Problems, "\n")
	if !strings.Contains(joined, "not trusted") || !strings.Contains(joined, "artifact digest mismatch") {
		t.Fatalf("problems = %v", verification.Problems)
	}
}
