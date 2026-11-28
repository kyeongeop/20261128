//! Provenance document parsing.
//!
//! Only explicitly recognized document shapes are interpreted. Unrecognized
//! JSON is returned as an unknown format so the verifier can require manual
//! confirmation instead of guessing at trust fields.

use serde_json::{Map, Value};

use crate::digest::normalize_sha256;
use crate::error::{
    PROVENANCE_FIELD_MISSING, PROVENANCE_PARSE, PROVENANCE_UNKNOWN_FORMAT, ProvenanceError,
    ProvenanceResult,
};
use crate::model::{DeclaredMaterial, Problem, ProvenanceDocument, ProvenanceFormat};

enum Shape {
    Statement,
    Compact,
    Unknown,
}

pub fn parse_provenance(bytes: &[u8]) -> ProvenanceResult<ProvenanceDocument> {
    if bytes.iter().all(|byte| byte.is_ascii_whitespace()) {
        return Err(ProvenanceError::new(
            PROVENANCE_PARSE,
            "provenance file is empty",
        ));
    }
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|err| ProvenanceError::new(PROVENANCE_PARSE, format!("invalid JSON: {err}")))?;
    let Some(root) = value.as_object() else {
        return Err(ProvenanceError::new(
            PROVENANCE_PARSE,
            "provenance document must be a JSON object",
        ));
    };

    match classify(root) {
        Shape::Statement => Ok(parse_statement(root)),
        Shape::Compact => Ok(parse_compact(root)),
        Shape::Unknown => Ok(ProvenanceDocument::unknown(vec![Problem::new(
            PROVENANCE_UNKNOWN_FORMAT,
            "unrecognized provenance format; manual confirmation required",
        )])),
    }
}

fn classify(root: &Map<String, Value>) -> Shape {
    let type_name = string_field(root, "_type").unwrap_or_default();
    let predicate_type = string_field(root, "predicateType")
        .or_else(|| string_field(root, "predicate_type"))
        .unwrap_or_default();
    let has_subject = root.get("subject").is_some_and(value_has_digest);
    let has_predicate = root.get("predicate").is_some_and(Value::is_object);

    if has_predicate
        && (predicate_type.contains("slsa.dev/provenance")
            || type_name.contains("in-toto.io/Statement")
            || has_subject)
    {
        return Shape::Statement;
    }
    if predicate_type.contains("slsa.dev/provenance") && root.contains_key("subject") {
        return Shape::Statement;
    }
    if type_name.contains("in-toto.io/Statement") && root.get("subject").is_some() {
        return Shape::Statement;
    }

    let compact_markers = [
        "builderId",
        "builder_id",
        "builderID",
        "artifactDigest",
        "artifact_digest",
        "artifactSHA256",
        "artifact_sha256",
        "subjectDigest",
        "subject_digest",
        "materialDigest",
        "material_digest",
        "sourceDigest",
        "source_digest",
    ];
    if compact_markers.iter().any(|key| root.contains_key(*key))
        || (root.contains_key("artifact") && (root.contains_key("builder") || has_subject))
    {
        return Shape::Compact;
    }
    Shape::Unknown
}

fn parse_statement(root: &Map<String, Value>) -> ProvenanceDocument {
    let predicate = object_field(root, "predicate").unwrap_or(root);
    let predicate_type = string_field(root, "predicateType")
        .or_else(|| string_field(root, "predicate_type"))
        .unwrap_or_default();
    let type_name = string_field(root, "_type").unwrap_or_default();
    let format = if predicate_type.contains("slsa.dev/provenance")
        || type_name.contains("slsa.dev/provenance")
    {
        ProvenanceFormat::Slsa
    } else {
        ProvenanceFormat::InToto
    };

    let builder_id = find_builder(root).or_else(|| find_builder(predicate));
    let (artifact_sha256, subject_name) = find_subject(root);
    let materials = find_statement_materials(root, predicate);
    finish_document(format, builder_id, artifact_sha256, subject_name, materials)
}

fn parse_compact(root: &Map<String, Value>) -> ProvenanceDocument {
    let builder_id = find_builder(root);
    let (artifact_sha256, subject_name) = find_compact_artifact(root);
    let materials = find_compact_materials(root);
    finish_document(
        ProvenanceFormat::Compact,
        builder_id,
        artifact_sha256,
        subject_name,
        materials,
    )
}

fn finish_document(
    format: ProvenanceFormat,
    builder_id: Option<String>,
    artifact_sha256: Option<String>,
    subject_name: Option<String>,
    mut materials: Vec<DeclaredMaterial>,
) -> ProvenanceDocument {
    materials.sort_by(|left, right| {
        left.uri
            .cmp(&right.uri)
            .then_with(|| left.sha256.cmp(&right.sha256))
    });
    materials.dedup_by(|left, right| {
        left.uri == right.uri && left.sha256 == right.sha256 && left.raw_digest == right.raw_digest
    });

    let mut missing_fields = Vec::new();
    if builder_id.as_deref().is_none_or(str::is_empty) {
        missing_fields.push("builder_id".to_owned());
    }
    if materials.is_empty() {
        missing_fields.push("materials".to_owned());
    } else if materials.iter().any(|material| !material.digest_valid) {
        missing_fields.push("material_sha256".to_owned());
    }
    if artifact_sha256.is_none() {
        missing_fields.push("artifact_sha256".to_owned());
    }

    let mut problems = Vec::new();
    if !missing_fields.is_empty() {
        problems.push(Problem::new(
            PROVENANCE_FIELD_MISSING,
            format!(
                "required provenance fields missing: {}",
                missing_fields.join(", ")
            ),
        ));
    }
    ProvenanceDocument {
        format,
        builder_id,
        artifact_sha256,
        subject_name,
        materials,
        missing_fields,
        problems,
    }
}

fn value_has_digest(value: &Value) -> bool {
    match value {
        Value::Array(items) => items.iter().any(value_has_digest),
        Value::Object(object) => {
            object.contains_key("digest")
                || object.contains_key("sha256")
                || object.contains_key("hash")
                || object.contains_key("checksum")
        }
        Value::String(text) => normalize_sha256(text).is_some(),
        _ => false,
    }
}

fn object_field<'a>(object: &'a Map<String, Value>, key: &str) -> Option<&'a Map<String, Value>> {
    object.get(key).and_then(Value::as_object)
}

fn string_field(object: &Map<String, Value>, key: &str) -> Option<String> {
    object
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_owned)
}

fn raw_string(value: &Value) -> Option<String> {
    match value {
        Value::String(text) if !text.trim().is_empty() => Some(text.trim().to_owned()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

fn find_builder(container: &Map<String, Value>) -> Option<String> {
    for key in ["builderId", "builder_id", "builderID"] {
        if let Some(text) = string_field(container, key) {
            return Some(text);
        }
    }
    if let Some(value) = container.get("builder")
        && let Some(id) = builder_from_value(value)
    {
        return Some(id);
    }
    for key in ["runDetails", "buildDefinition"] {
        if let Some(nested) = object_field(container, key)
            && let Some(id) = find_builder(nested)
        {
            return Some(id);
        }
    }
    None
}

fn builder_from_value(value: &Value) -> Option<String> {
    if let Some(text) = raw_string(value) {
        return Some(text);
    }
    let object = value.as_object()?;
    for key in ["id", "uri", "name", "builderId", "builder_id"] {
        if let Some(text) = string_field(object, key) {
            return Some(text);
        }
    }
    None
}

fn find_subject(root: &Map<String, Value>) -> (Option<String>, Option<String>) {
    for key in ["subject", "subjects"] {
        if let Some(value) = root.get(key)
            && let Some((digest, name)) = find_digest_and_name(value)
        {
            return (digest, name);
        }
    }
    for key in ["artifact", "product"] {
        if let Some(value) = root.get(key)
            && let Some((digest, name)) = find_digest_and_name(value)
        {
            return (digest, name);
        }
    }
    (None, None)
}

fn find_digest_and_name(value: &Value) -> Option<(Option<String>, Option<String>)> {
    match value {
        Value::Array(items) => {
            let mut first_name = None;
            for item in items {
                if let Some((digest, name)) = find_digest_and_name(item) {
                    if first_name.is_none() {
                        first_name = name.clone();
                    }
                    if digest.is_some() {
                        return Some((digest, name.or(first_name)));
                    }
                }
            }
            first_name.map(|name| (None, Some(name)))
        }
        Value::Object(object) => {
            let name = ["name", "filename", "file_name", "path", "uri"]
                .iter()
                .find_map(|key| string_field(object, key));
            for key in ["digest", "sha256", "hash", "checksum"] {
                if let Some(value) = object.get(key) {
                    let digest = digest_from_value(value);
                    if digest.sha256.is_some() || digest.raw.is_some() {
                        return Some((digest.sha256, name));
                    }
                }
            }
            name.map(|name| (None, Some(name)))
        }
        Value::String(text) => normalize_sha256(text).map(|digest| (Some(digest), None)),
        _ => None,
    }
}

#[derive(Default)]
struct DigestValue {
    sha256: Option<String>,
    raw: Option<String>,
}

fn digest_from_value(value: &Value) -> DigestValue {
    if let Some(text) = raw_string(value) {
        return DigestValue {
            sha256: normalize_sha256(&text),
            raw: Some(text),
        };
    }
    let Some(object) = value.as_object() else {
        return DigestValue::default();
    };
    for key in ["sha256", "digest", "hash", "checksum"] {
        if let Some(inner) = object.get(key) {
            let digest = digest_from_value(inner);
            if digest.sha256.is_some() || digest.raw.is_some() {
                return digest;
            }
        }
    }
    for (key, inner) in object {
        if let Some(raw) = raw_string(inner) {
            return DigestValue {
                sha256: None,
                raw: Some(format!("{key}:{raw}")),
            };
        }
    }
    DigestValue::default()
}

fn parse_declared_material(value: &Value, fallback_uri: Option<&str>) -> DeclaredMaterial {
    let mut uri = fallback_uri.unwrap_or("unknown").to_owned();
    let mut digest = DigestValue::default();
    match value {
        Value::Object(object) => {
            for key in ["uri", "name", "path", "repository", "source", "url"] {
                if let Some(text) = string_field(object, key) {
                    uri = text;
                    break;
                }
            }
            for key in ["digest", "sha256", "hash", "checksum"] {
                if let Some(inner) = object.get(key) {
                    digest = digest_from_value(inner);
                    if digest.sha256.is_some() || digest.raw.is_some() {
                        break;
                    }
                }
            }
        }
        Value::String(text) => {
            digest = DigestValue {
                sha256: normalize_sha256(text),
                raw: Some(text.clone()),
            };
        }
        _ => {}
    }
    DeclaredMaterial {
        uri,
        digest_valid: digest.sha256.is_some(),
        sha256: digest.sha256,
        raw_digest: digest.raw,
    }
}

fn looks_like_material(object: &Map<String, Value>) -> bool {
    [
        "uri",
        "name",
        "path",
        "source",
        "repository",
        "url",
        "digest",
        "sha256",
        "hash",
        "checksum",
    ]
    .iter()
    .any(|key| object.contains_key(*key))
}

fn parse_materials_value(value: &Value, output: &mut Vec<DeclaredMaterial>) {
    match value {
        Value::Array(items) => {
            for item in items {
                output.push(parse_declared_material(item, None));
            }
        }
        Value::Object(object) if looks_like_material(object) => {
            output.push(parse_declared_material(value, None));
        }
        Value::Object(object) => {
            let mut keys: Vec<&String> = object.keys().collect();
            keys.sort();
            for key in keys {
                output.push(parse_declared_material(&object[key], Some(key)));
            }
        }
        Value::String(text) if normalize_sha256(text).is_some() => {
            output.push(parse_declared_material(value, None));
        }
        Value::String(_) => output.push(parse_declared_material(value, None)),
        _ => {}
    }
}

fn find_statement_materials(
    root: &Map<String, Value>,
    predicate: &Map<String, Value>,
) -> Vec<DeclaredMaterial> {
    let mut materials = Vec::new();
    for key in ["materials", "inputs", "sources"] {
        if let Some(value) = predicate.get(key) {
            parse_materials_value(value, &mut materials);
        }
    }
    for key in ["resolvedDependencies", "resolved_dependencies"] {
        if let Some(value) = predicate.get(key) {
            parse_materials_value(value, &mut materials);
        }
    }
    if let Some(build_definition) = object_field(predicate, "buildDefinition") {
        for key in ["resolvedDependencies", "resolved_dependencies", "materials"] {
            if let Some(value) = build_definition.get(key) {
                parse_materials_value(value, &mut materials);
            }
        }
    }
    for key in ["materials", "resolvedDependencies"] {
        if let Some(value) = root.get(key) {
            parse_materials_value(value, &mut materials);
        }
    }
    materials
}

fn find_compact_artifact(root: &Map<String, Value>) -> (Option<String>, Option<String>) {
    let (subject_digest, subject_name) = find_subject(root);
    if subject_digest.is_some() {
        return (subject_digest, subject_name);
    }
    let name = ["artifactName", "artifact_name", "name"]
        .iter()
        .find_map(|key| string_field(root, key));
    for key in [
        "artifactDigest",
        "artifact_digest",
        "artifactSHA256",
        "artifact_sha256",
        "productDigest",
        "product_digest",
        "subjectDigest",
        "subject_digest",
        "sha256",
        "digest",
    ] {
        if let Some(value) = root.get(key) {
            let digest = digest_from_value(value);
            if digest.sha256.is_some() {
                return (digest.sha256, name.clone());
            }
        }
    }
    (None, name.or(subject_name))
}

fn find_compact_materials(root: &Map<String, Value>) -> Vec<DeclaredMaterial> {
    let mut materials = Vec::new();
    for key in ["materials", "inputs", "sources", "material"] {
        if let Some(value) = root.get(key) {
            parse_materials_value(value, &mut materials);
        }
    }
    for key in [
        "materialDigest",
        "material_digest",
        "sourceDigest",
        "source_digest",
    ] {
        if let Some(value) = root.get(key) {
            let digest = digest_from_value(value);
            if digest.sha256.is_some() || digest.raw.is_some() {
                materials.push(DeclaredMaterial {
                    uri: "unknown".to_owned(),
                    digest_valid: digest.sha256.is_some(),
                    sha256: digest.sha256,
                    raw_digest: digest.raw,
                });
                break;
            }
        }
    }
    materials
}
