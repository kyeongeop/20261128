package repository

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

type provenanceMaterial struct {
	URI          string
	SHA256       string
	RawDigest    string
	DigestValid  bool
	MissingField bool
}

type Provenance struct {
	Present        bool
	Invalid        bool
	ParseError     string
	BuilderID      string
	Materials      []provenanceMaterial
	ArtifactSHA256 string
	SubjectName    string
	MissingFields  []string
}

// ParseProvenance accepts both the SLSA/in-toto statement shape and a compact
// internal shape. Unknown JSON fields are ignored on purpose: provenance files
// produced by different build systems commonly carry extra predicate data.
func ParseProvenance(data []byte) (Provenance, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return invalidProvenance("provenance file is empty"), nil
	}

	var decoded any
	if err := json.Unmarshal(data, &decoded); err != nil {
		return invalidProvenance("invalid provenance JSON: " + err.Error()), nil
	}
	root, ok := decoded.(map[string]any)
	if !ok {
		return invalidProvenance("provenance must be a JSON object"), nil
	}

	provenance := Provenance{Present: true}
	provenance.BuilderID = findBuilderID(root)
	provenance.ArtifactSHA256, provenance.SubjectName = findArtifact(root)
	provenance.Materials = findMaterials(root)
	provenance.MissingFields = missingProvenanceFields(provenance)
	return provenance, nil
}

func invalidProvenance(message string) Provenance {
	return Provenance{
		Present:       true,
		Invalid:       true,
		ParseError:    message,
		MissingFields: []string{"builder_id", "materials", "artifact_sha256"},
	}
}

func findBuilderID(root map[string]any) string {
	containers := []map[string]any{root}
	if predicate := objectValue(root["predicate"]); predicate != nil {
		containers = append(containers, predicate)
		for _, key := range []string{"runDetails", "buildDefinition"} {
			if nested := objectValue(predicate[key]); nested != nil {
				containers = append(containers, nested)
			}
		}
	}
	for _, container := range containers {
		for _, key := range []string{"builderId", "builder_id", "builderID"} {
			if value := stringValue(container[key]); value != "" {
				return value
			}
		}
		if value, ok := container["builder"]; ok {
			if id := builderFromValue(value); id != "" {
				return id
			}
		}
	}
	return ""
}

func builderFromValue(value any) string {
	if text := stringValue(value); text != "" {
		return text
	}
	object := objectValue(value)
	if object == nil {
		return ""
	}
	for _, key := range []string{"id", "uri", "name", "builderId", "builder_id"} {
		if text := stringValue(object[key]); text != "" {
			return text
		}
	}
	return ""
}

func findArtifact(root map[string]any) (digest, name string) {
	if subjects, ok := root["subject"].([]any); ok {
		for _, item := range subjects {
			if candidate, candidateName := digestAndName(item); candidate != "" {
				return candidate, candidateName
			}
		}
	}
	if subjects, ok := root["subjects"].([]any); ok {
		for _, item := range subjects {
			if candidate, candidateName := digestAndName(item); candidate != "" {
				return candidate, candidateName
			}
		}
	}
	for _, key := range []string{"artifact", "product", "subject"} {
		if value, ok := root[key]; ok {
			candidate, candidateName := digestAndName(value)
			if candidate != "" {
				return candidate, candidateName
			}
			if name == "" && candidateName != "" {
				name = candidateName
			}
		}
	}
	for _, key := range []string{
		"artifactDigest", "artifact_digest", "artifactSHA256", "artifact_sha256",
		"productDigest", "product_digest", "subjectDigest", "subject_digest",
		"sha256", "digest",
	} {
		if candidate, ok := digestFromValue(root[key]); ok {
			return candidate, name
		}
	}
	return "", name
}

func digestAndName(value any) (digest, name string) {
	object := objectValue(value)
	if object == nil {
		candidate, ok := digestFromValue(value)
		if ok {
			return candidate, ""
		}
		return "", ""
	}
	for _, key := range []string{"name", "filename", "uri", "path"} {
		if text := stringValue(object[key]); text != "" {
			name = text
			break
		}
	}
	for _, key := range []string{"digest", "sha256", "hash", "checksum"} {
		if candidate, ok := digestFromValue(object[key]); ok {
			return candidate, name
		}
	}
	return "", name
}

func findMaterials(root map[string]any) []provenanceMaterial {
	var materials []provenanceMaterial
	containers := []map[string]any{root}
	if predicate := objectValue(root["predicate"]); predicate != nil {
		containers = append(containers, predicate)
		if buildDefinition := objectValue(predicate["buildDefinition"]); buildDefinition != nil {
			containers = append(containers, buildDefinition)
		}
	}

	for _, container := range containers {
		for _, key := range []string{"materials", "inputs", "sources"} {
			if value, ok := container[key]; ok {
				materials = append(materials, parseMaterials(value)...)
			}
		}
		if value, ok := container["resolvedDependencies"]; ok {
			materials = append(materials, parseMaterials(value)...)
		}
		for _, key := range []string{"materialDigest", "material_digest", "sourceDigest", "source_digest"} {
			if digest, ok := digestFromValue(container[key]); ok {
				materials = append(materials, provenanceMaterial{
					URI:         UnknownValue,
					SHA256:      digest,
					DigestValid: true,
				})
				break
			}
		}
	}

	materials = deduplicateMaterials(materials)
	sort.Slice(materials, func(i, j int) bool {
		if materials[i].URI == materials[j].URI {
			return materials[i].SHA256 < materials[j].SHA256
		}
		return materials[i].URI < materials[j].URI
	})
	return materials
}

func parseMaterials(value any) []provenanceMaterial {
	switch typed := value.(type) {
	case []any:
		result := make([]provenanceMaterial, 0, len(typed))
		for _, item := range typed {
			result = append(result, parseMaterial(item, ""))
		}
		return result
	case map[string]any:
		if looksLikeMaterial(typed) {
			return []provenanceMaterial{parseMaterial(typed, "")}
		}
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		result := make([]provenanceMaterial, 0, len(keys))
		for _, key := range keys {
			result = append(result, parseMaterial(typed[key], key))
		}
		return result
	case string:
		if digest, ok := normalizeDigest(typed); ok {
			return []provenanceMaterial{{URI: UnknownValue, SHA256: digest, DigestValid: true}}
		}
	}
	return nil
}

func looksLikeMaterial(object map[string]any) bool {
	for _, key := range []string{"uri", "name", "path", "source", "digest", "sha256", "hash", "checksum"} {
		if _, ok := object[key]; ok {
			return true
		}
	}
	return false
}

func parseMaterial(value any, fallbackURI string) provenanceMaterial {
	material := provenanceMaterial{URI: fallbackURI}
	if object := objectValue(value); object != nil {
		for _, key := range []string{"uri", "name", "path", "repository", "source", "url"} {
			if text := stringValue(object[key]); text != "" {
				material.URI = text
				break
			}
		}
		for _, key := range []string{"sha256", "hash", "checksum", "digest"} {
			if raw := rawString(object[key]); raw != "" {
				material.RawDigest = raw
				if digest, ok := normalizeDigest(raw); ok {
					material.SHA256 = digest
					material.DigestValid = true
				}
				break
			}
			if digest, ok := digestFromValue(object[key]); ok {
				material.RawDigest = digest
				material.SHA256 = digest
				material.DigestValid = true
				break
			}
		}
	} else if raw := rawString(value); raw != "" {
		material.RawDigest = raw
		if digest, ok := normalizeDigest(raw); ok {
			material.SHA256 = digest
			material.DigestValid = true
		}
	}
	if material.URI == "" {
		material.URI = UnknownValue
	}
	if material.SHA256 == "" {
		material.MissingField = true
	}
	return material
}

func deduplicateMaterials(materials []provenanceMaterial) []provenanceMaterial {
	seen := make(map[string]struct{}, len(materials))
	result := make([]provenanceMaterial, 0, len(materials))
	for _, material := range materials {
		key := material.URI + "\x00" + material.SHA256 + "\x00" + material.RawDigest
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		result = append(result, material)
	}
	return result
}

func missingProvenanceFields(provenance Provenance) []string {
	missing := make([]string, 0)
	if provenance.BuilderID == "" {
		missing = append(missing, "builder_id")
	}
	if len(provenance.Materials) == 0 {
		missing = append(missing, "materials")
	} else {
		for _, material := range provenance.Materials {
			if !material.DigestValid {
				missing = append(missing, "material_sha256")
				break
			}
		}
	}
	if provenance.ArtifactSHA256 == "" {
		missing = append(missing, "artifact_sha256")
	}
	return missing
}

func digestFromValue(value any) (string, bool) {
	if text := rawString(value); text != "" {
		return normalizeDigest(text)
	}
	object := objectValue(value)
	if object == nil {
		return "", false
	}
	for _, key := range []string{"sha256", "digest", "hash", "checksum"} {
		if text := rawString(object[key]); text != "" {
			if digest, ok := normalizeDigest(text); ok {
				return digest, true
			}
		}
	}
	return "", false
}

func normalizeDigest(value string) (string, bool) {
	text := strings.TrimSpace(strings.ToLower(value))
	text = strings.TrimPrefix(text, "sha256:")
	text = strings.TrimPrefix(text, "sha256-")
	if len(text) != 64 {
		return "", false
	}
	for _, character := range text {
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return "", false
		}
	}
	return text, true
}

func objectValue(value any) map[string]any {
	object, _ := value.(map[string]any)
	return object
}

func stringValue(value any) string {
	text, _ := value.(string)
	return strings.TrimSpace(text)
}

func rawString(value any) string {
	switch typed := value.(type) {
	case string:
		return strings.TrimSpace(typed)
	case json.Number:
		return typed.String()
	case float64:
		return fmt.Sprintf("%v", typed)
	default:
		return ""
	}
}
