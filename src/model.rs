//! Fixture input models and report output builders.
//!
//! Only `serde_json` is used for JSON handling: fixtures are parsed into
//! [`serde_json::Value`] and validated field by field so that bad input always
//! maps to one of the stable error codes in [`crate::error`].

use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use crate::error::{Error, ErrorCode, Result};

fn require_str<'a>(object: &'a Map<String, Value>, field: &str, source: &str) -> Result<&'a str> {
    match object.get(field).and_then(Value::as_str) {
        Some(value) if !value.is_empty() => Ok(value),
        _ => Err(Error::invalid_schema(format!(
            "{source}: field `{field}` must be a non-empty string"
        ))),
    }
}

fn optional_str<'a>(object: &'a Map<String, Value>, field: &str) -> Option<&'a str> {
    object
        .get(field)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

fn require_array<'a>(
    object: &'a Map<String, Value>,
    field: &str,
    source: &str,
) -> Result<&'a [Value]> {
    match object.get(field).and_then(Value::as_array) {
        Some(values) => Ok(values),
        None => Err(Error::invalid_schema(format!(
            "{source}: field `{field}` must be an array"
        ))),
    }
}

/// A single source file entry attached to a build target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceFile {
    /// Repository-relative source path, e.g. `services/gateway/src/main.rs`.
    pub path: String,
    /// Optional language/role label from the fixture, e.g. `rust`, `c`.
    pub kind: Option<String>,
}

/// One build target declared by a project manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildTarget {
    /// Owning project identifier, e.g. `services/gateway`.
    pub project: String,
    /// Target identifier unique inside the project, e.g. `gateway-bin`.
    pub name: String,
    /// Target kind (`bin`, `cdylib`, `staticlib`, ...).
    pub kind: String,
    /// Repository-relative artifact path emitted by the link step.
    pub artifact: String,
    /// Full link command line recorded by the build.
    pub link_command: String,
    /// Source files compiled into this target.
    pub sources: Vec<SourceFile>,
}

impl BuildTarget {
    /// Stable `project/target` identifier used by report jump links.
    pub fn target_id(&self) -> String {
        format!("{}/{}", self.project, self.name)
    }

    /// Base file name of the produced artifact.
    pub fn artifact_name(&self) -> String {
        Path::new(&self.artifact)
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| self.artifact.clone())
    }

    fn from_value(value: &Value, project: &str, index: usize) -> Result<Self> {
        let object = value.as_object().ok_or_else(|| {
            Error::invalid_schema(format!(
                "project `{project}` target #{index}: must be a JSON object"
            ))
        })?;
        let source = format!("project `{project}` target #{index}");
        let name = require_str(object, "name", &source)?.to_owned();
        let kind = require_str(object, "kind", &source)?.to_owned();
        let artifact = require_str(object, "artifact", &source)?.to_owned();
        let link_command = require_str(object, "link_command", &source)?.to_owned();
        let mut sources = Vec::new();
        for source_value in require_array(object, "sources", &source)? {
            let source_object = source_value.as_object().ok_or_else(|| {
                Error::invalid_schema(format!("{source}: every source must be a JSON object"))
            })?;
            let path = require_str(source_object, "path", &source)?.to_owned();
            let kind = optional_str(source_object, "kind").map(str::to_owned);
            sources.push(SourceFile { path, kind });
        }
        Ok(BuildTarget {
            project: project.to_owned(),
            name,
            kind,
            artifact,
            link_command,
            sources,
        })
    }
}

/// All build targets declared by `build-manifest.json`.
#[derive(Debug, Clone, Default)]
pub struct BuildManifest {
    pub targets: Vec<BuildTarget>,
}

impl BuildManifest {
    pub fn from_value(value: Value) -> Result<Self> {
        let root = value
            .as_object()
            .ok_or_else(|| Error::invalid_schema("build manifest: root must be a JSON object"))?;
        let projects = require_array(root, "projects", "build manifest")?;
        let mut targets = Vec::new();
        for project_value in projects {
            let project_object = project_value.as_object().ok_or_else(|| {
                Error::invalid_schema("build manifest: every project must be a JSON object")
            })?;
            let project = require_str(project_object, "project", "build manifest")?;
            let target_values =
                require_array(project_object, "targets", &format!("project `{project}`"))?;
            for (index, target_value) in target_values.iter().enumerate() {
                targets.push(BuildTarget::from_value(target_value, project, index)?);
            }
        }
        Ok(BuildManifest { targets })
    }
}

/// One finding from the security scan. The scanner only knows artifact names
/// (and optionally hashes/build IDs); attribution fills in project and target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityIssue {
    pub issue_id: String,
    pub severity: String,
    pub rule: String,
    pub artifact: String,
    pub detail: String,
    pub sha256: Option<String>,
    pub build_id: Option<String>,
}

impl SecurityIssue {
    fn from_value(value: &Value, index: usize) -> Result<Self> {
        let object = value.as_object().ok_or_else(|| {
            Error::invalid_schema(format!(
                "security report issue #{index}: must be a JSON object"
            ))
        })?;
        let source = format!("security report issue #{index}");
        Ok(SecurityIssue {
            issue_id: require_str(object, "id", &source)?.to_owned(),
            severity: require_str(object, "severity", &source)?.to_owned(),
            rule: require_str(object, "rule", &source)?.to_owned(),
            artifact: require_str(object, "artifact", &source)?.to_owned(),
            detail: require_str(object, "detail", &source)?.to_owned(),
            sha256: optional_str(object, "sha256").map(str::to_owned),
            build_id: optional_str(object, "build_id").map(str::to_owned),
        })
    }
}

/// Parsed `security-report.json`.
#[derive(Debug, Clone, Default)]
pub struct SecurityReport {
    pub issues: Vec<SecurityIssue>,
}

impl SecurityReport {
    pub fn from_value(value: Value) -> Result<Self> {
        let root = value
            .as_object()
            .ok_or_else(|| Error::invalid_schema("security report: root must be a JSON object"))?;
        let issue_values = require_array(root, "issues", "security report")?;
        let issues = issue_values
            .iter()
            .enumerate()
            .map(|(index, value)| SecurityIssue::from_value(value, index))
            .collect::<Result<Vec<_>>>()?;
        Ok(SecurityReport { issues })
    }
}

/// Insertion-ordered JSON object helper (serde_json preserves insertion order).
pub(crate) fn json_object() -> Map<String, Value> {
    Map::new()
}

pub(crate) fn json_string(value: impl Into<String>) -> Value {
    Value::String(value.into())
}

pub(crate) fn push_error(
    object: &mut Map<String, Value>,
    code: ErrorCode,
    message: impl Into<String>,
) {
    let entry = object
        .entry("errors")
        .or_insert_with(|| Value::Array(Vec::new()));
    let array = entry.as_array_mut().expect("errors is always an array");
    let mut error = json_object();
    error.insert("code".to_owned(), json_string(code.code()));
    error.insert("message".to_owned(), json_string(message));
    array.push(Value::Object(error));
}

/// Resolve a repository-relative fixture path and verify it stays inside root.
pub fn resolve_under_root(root: &Path, relative: &str) -> Result<PathBuf> {
    let candidate = root.join(relative);
    let canonical_root = root
        .canonicalize()
        .map_err(|_| Error::file_not_found(&PathBuf::from(root)))?;
    let canonical = candidate
        .canonicalize()
        .map_err(|_| Error::file_not_found(&candidate))?;
    if !canonical.starts_with(&canonical_root) {
        return Err(Error::path_traversal(&PathBuf::from(relative)));
    }
    Ok(canonical)
}

/// Resolve an output path that may not exist yet, verifying containment.
pub fn resolve_output_under_root(root: &Path, relative: &Path) -> Result<PathBuf> {
    let canonical_root = root
        .canonicalize()
        .map_err(|_| Error::file_not_found(root))?;
    let candidate = if relative.is_absolute() {
        relative.to_path_buf()
    } else {
        canonical_root.join(relative)
    };
    if let Some(parent) = candidate.parent() {
        std::fs::create_dir_all(parent).map_err(|_| Error::file_not_found(relative))?;
    }
    let parent = candidate
        .parent()
        .ok_or_else(|| Error::path_traversal(relative))?
        .canonicalize()
        .map_err(|_| Error::file_not_found(relative))?;
    let file_name = candidate
        .file_name()
        .ok_or_else(|| Error::path_traversal(relative))?;
    let resolved = parent.join(file_name);
    if !resolved.starts_with(&canonical_root) {
        return Err(Error::path_traversal(relative));
    }
    Ok(resolved)
}
