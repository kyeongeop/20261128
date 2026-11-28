package repository

import (
	"path"
	"sort"
	"strings"
	"time"
)

var defaultTrustedBuilders = []string{"internal-builder"}

type Verifier struct {
	trusted map[string]struct{}
	now     func() time.Time
}

func NewVerifier(trustedBuilders []string) *Verifier {
	return NewVerifierWithClock(trustedBuilders, time.Now)
}

func NewVerifierWithClock(trustedBuilders []string, now func() time.Time) *Verifier {
	if len(trustedBuilders) == 0 {
		trustedBuilders = defaultTrustedBuilders
	}
	if now == nil {
		now = time.Now
	}
	trusted := make(map[string]struct{}, len(trustedBuilders))
	for _, builder := range trustedBuilders {
		builder = strings.TrimSpace(builder)
		if builder != "" {
			trusted[builder] = struct{}{}
		}
	}
	if len(trusted) == 0 {
		for _, builder := range defaultTrustedBuilders {
			trusted[builder] = struct{}{}
		}
	}
	return &Verifier{trusted: trusted, now: now}
}

func (v *Verifier) TrustedBuilder(id string) bool {
	_, ok := v.trusted[strings.TrimSpace(id)]
	return ok
}

type VerifyInput struct {
	Artifact         ArtifactEvidence
	Provenance       Provenance
	MaterialContents map[string][]byte
}

// Verify checks the three trust anchors required for the stable channel:
// builder identity, material digests, and the artifact digest. Missing values
// are reported as unknown on the release page and keep the release in the
// candidate channel instead of making the page fail.
func (v *Verifier) Verify(input VerifyInput) (ProvenanceSummary, Verification) {
	summary := summarizeProvenance(input.Provenance)
	verification := Verification{
		Status:    StatusFailed,
		Channel:   ChannelCandidate,
		CheckedAt: v.now().UTC(),
		Problems:  make([]string, 0),
	}

	if !input.Provenance.Present {
		verification.Status = StatusUnverified
		verification.Problems = append(verification.Problems, "provenance file was not provided")
		return summary, verification
	}
	if input.Provenance.Invalid {
		verification.Problems = append(verification.Problems, input.Provenance.ParseError)
		return summary, verification
	}

	summary.BuilderTrusted = v.TrustedBuilder(input.Provenance.BuilderID)
	switch {
	case input.Provenance.BuilderID == "":
		verification.Problems = append(verification.Problems,
			"builder identity is missing from provenance")
	case !summary.BuilderTrusted:
		verification.Problems = append(verification.Problems,
			"builder "+input.Provenance.BuilderID+" is not trusted")
	default:
		verification.BuilderVerified = true
	}

	materialsOK := verifyMaterials(&summary, input.MaterialContents, &verification)
	verification.MaterialsVerified = materialsOK

	switch {
	case input.Provenance.ArtifactSHA256 == "":
		verification.Problems = append(verification.Problems,
			"artifact digest is missing from provenance")
	case input.Provenance.ArtifactSHA256 != input.Artifact.SHA256:
		verification.Problems = append(verification.Problems,
			"artifact digest mismatch: provenance declares "+
				input.Provenance.ArtifactSHA256+", uploaded archive is "+input.Artifact.SHA256)
	default:
		verification.ArtifactVerified = true
	}

	if verification.BuilderVerified &&
		verification.MaterialsVerified &&
		verification.ArtifactVerified {
		verification.Status = StatusVerified
		verification.Channel = ChannelStable
	}
	return summary, verification
}

func summarizeProvenance(provenance Provenance) ProvenanceSummary {
	summary := ProvenanceSummary{
		Present:        provenance.Present,
		BuilderID:      provenance.BuilderID,
		Materials:      make([]Material, 0, len(provenance.Materials)),
		ArtifactSHA256: provenance.ArtifactSHA256,
		SubjectName:    provenance.SubjectName,
		MissingFields:  append([]string(nil), provenance.MissingFields...),
	}
	if summary.BuilderID == "" {
		summary.BuilderID = UnknownValue
	}
	if summary.ArtifactSHA256 == "" {
		summary.ArtifactSHA256 = UnknownValue
	}
	for _, material := range provenance.Materials {
		item := Material{
			URI:         material.URI,
			SHA256:      material.SHA256,
			DigestValid: material.DigestValid,
		}
		if item.URI == "" {
			item.URI = UnknownValue
		}
		if item.SHA256 == "" {
			item.SHA256 = UnknownValue
		}
		summary.Materials = append(summary.Materials, item)
	}
	sort.Slice(summary.Materials, func(i, j int) bool {
		return summary.Materials[i].URI < summary.Materials[j].URI
	})
	return summary
}

func verifyMaterials(summary *ProvenanceSummary, contents map[string][]byte, verification *Verification) bool {
	if len(summary.Materials) == 0 {
		verification.Problems = append(verification.Problems,
			"provenance does not declare any material digests")
		return false
	}

	valid := true
	for index := range summary.Materials {
		material := &summary.Materials[index]
		switch {
		case !material.DigestValid && material.SHA256 == UnknownValue:
			verification.Problems = append(verification.Problems,
				"material "+material.URI+" has no sha256 digest")
			valid = false
		case !material.DigestValid:
			verification.Problems = append(verification.Problems,
				"material "+material.URI+" has an invalid sha256 digest")
			valid = false
		}
	}

	names := make([]string, 0, len(contents))
	for name := range contents {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		data := contents[name]
		actual := SHA256Hex(data)
		index := findMaterial(summary.Materials, name)
		if index < 0 {
			verification.Problems = append(verification.Problems,
				"uploaded material "+name+" is not declared in provenance")
			valid = false
			continue
		}
		material := &summary.Materials[index]
		if !material.DigestValid {
			continue
		}
		if actual != material.SHA256 {
			verification.Problems = append(verification.Problems,
				"material digest mismatch for "+material.URI+
					": provenance declares "+material.SHA256+", uploaded material is "+actual)
			valid = false
			continue
		}
		material.ContentVerified = true
	}
	return valid
}

func findMaterial(materials []Material, name string) int {
	cleaned := strings.TrimPrefix(name, "material:")
	base := path.Base(strings.Split(cleaned, "?")[0])
	for index, material := range materials {
		if material.URI == cleaned || material.URI == name {
			return index
		}
		if strings.HasSuffix(material.URI, "/"+cleaned) || strings.HasSuffix(material.URI, "/"+base) {
			return index
		}
		if path.Base(strings.Split(material.URI, "?")[0]) == base {
			return index
		}
	}
	return -1
}
