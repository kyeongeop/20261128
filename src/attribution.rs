//! Core attribution engine: build the artifact -> target mapping and resolve
//! every security issue to a project/target, preserving conflicts.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use crate::error::{ErrorCode, Result};
use crate::inspect::{ArtifactInfo, inspect_bytes};
use crate::model::{
    BuildManifest, BuildTarget, SecurityIssue, SecurityReport, json_object, json_string,
    push_error, resolve_under_root,
};

/// One target resolved against its on-disk artifact.
#[derive(Debug, Clone)]
struct TargetEntry {
    target: BuildTarget,
    info: Option<ArtifactInfo>,
    errors: Vec<(ErrorCode, String)>,
}

/// All targets that emit artifacts sharing one base file name.
#[derive(Debug, Clone, Default)]
struct NameGroup {
    /// Every target emitting this artifact name, including duplicates that
    /// share the exact same output path (preserved as conflicts).
    entries: Vec<TargetEntry>,
}

/// Outcome of resolving one security issue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssueStatus {
    /// Exactly one target owns the artifact.
    Attributed,
    /// Multiple targets emit artifacts with this name; none could be selected.
    Conflict,
    /// A hash/build ID picked one target despite a name collision.
    ResolvedByHash,
    /// No build target produces an artifact with this name.
    Unattributed,
}

impl IssueStatus {
    fn as_str(self) -> &'static str {
        match self {
            IssueStatus::Attributed => "attributed",
            IssueStatus::Conflict => "conflict",
            IssueStatus::ResolvedByHash => "resolved_by_hash",
            IssueStatus::Unattributed => "unattributed",
        }
    }
}

/// Indexed build graph plus inspected artifact metadata.
#[derive(Debug, Clone, Default)]
pub struct AttributionIndex {
    groups: BTreeMap<String, NameGroup>,
}

impl AttributionIndex {
    /// Build the index from a manifest, reading and inspecting every artifact
    /// fixture under `root`. Read/parse failures are recorded, not fatal.
    pub fn build(root: &Path, manifest: &BuildManifest) -> Result<Self> {
        let mut groups: BTreeMap<String, NameGroup> = BTreeMap::new();

        for target in &manifest.targets {
            let mut errors = Vec::new();
            let info = load_artifact_info(root, target, &mut errors);

            let group = groups.entry(target.artifact_name()).or_default();
            let duplicate = group
                .entries
                .iter()
                .position(|entry| entry.target.artifact == target.artifact)
                .map(|position| group.entries[position].target.target_id());
            if let Some(existing_id) = duplicate {
                let message = format!(
                    "artifact `{}` is emitted by both `{}` and `{}`",
                    target.artifact,
                    existing_id,
                    target.target_id()
                );
                errors.push((ErrorCode::DuplicateTarget, message.clone()));
                if let Some(existing) = group
                    .entries
                    .iter_mut()
                    .find(|entry| entry.target.target_id() == existing_id)
                    && !existing.errors.iter().any(|(_, text)| text == &message)
                {
                    existing.errors.push((ErrorCode::DuplicateTarget, message));
                }
            }
            group.entries.push(TargetEntry {
                target: target.clone(),
                info,
                errors,
            });
        }

        Ok(AttributionIndex { groups })
    }

    /// Resolve one issue against the index.
    fn resolve_issue(
        &self,
        issue: &SecurityIssue,
    ) -> (IssueStatus, Vec<&TargetEntry>, Option<&TargetEntry>) {
        let Some(group) = self.groups.get(&basename(&issue.artifact)) else {
            return (IssueStatus::Unattributed, Vec::new(), None);
        };
        let candidates: Vec<&TargetEntry> = group.entries.iter().collect();
        let viable: Vec<&TargetEntry> = candidates
            .iter()
            .copied()
            .filter(|entry| entry.info.is_some())
            .collect();

        let selected = viable.iter().copied().find(|entry| {
            entry.info.as_ref().is_some_and(|info| {
                issue
                    .sha256
                    .as_deref()
                    .is_some_and(|hash| hash.eq_ignore_ascii_case(&info.sha256))
                    || issue
                        .build_id
                        .as_deref()
                        .zip(info.build_id.as_deref())
                        .is_some_and(|(wanted, actual)| wanted.eq_ignore_ascii_case(actual))
            })
        });

        match (viable.len(), selected) {
            (1, None) => (IssueStatus::Attributed, candidates, viable.first().copied()),
            (_, Some(entry)) => (IssueStatus::ResolvedByHash, candidates, Some(entry)),
            (0, _) => (IssueStatus::Unattributed, candidates, None),
            _ => (IssueStatus::Conflict, candidates, None),
        }
    }
}

fn basename(path: &str) -> String {
    Path::new(path)
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_owned())
}

fn load_artifact_info(
    root: &Path,
    target: &BuildTarget,
    errors: &mut Vec<(ErrorCode, String)>,
) -> Option<ArtifactInfo> {
    let path = match resolve_under_root(root, &target.artifact) {
        Ok(path) => path,
        Err(error) => {
            errors.push((error.code, error.message));
            return None;
        }
    };
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(_) => {
            errors.push((
                ErrorCode::FileNotFound,
                format!("cannot read fixture: {}", target.artifact),
            ));
            return None;
        }
    };
    match inspect_bytes(&bytes, &target.artifact) {
        Ok(info) => Some(info),
        Err(error) => {
            errors.push((error.code, error.message));
            None
        }
    }
}

fn target_jump(entry: &TargetEntry) -> Value {
    let mut jump = json_object();
    jump.insert("project".to_owned(), json_string(&entry.target.project));
    jump.insert("target".to_owned(), json_string(&entry.target.name));
    jump.insert(
        "target_id".to_owned(),
        json_string(entry.target.target_id()),
    );
    jump.insert(
        "artifact_path".to_owned(),
        json_string(&entry.target.artifact),
    );
    jump.insert(
        "link_command".to_owned(),
        json_string(&entry.target.link_command),
    );
    jump.insert(
        "sources".to_owned(),
        Value::Array(
            entry
                .target
                .sources
                .iter()
                .map(|source| {
                    let mut object = json_object();
                    object.insert("path".to_owned(), json_string(&source.path));
                    if let Some(kind) = &source.kind {
                        object.insert("kind".to_owned(), json_string(kind));
                    }
                    Value::Object(object)
                })
                .collect(),
        ),
    );
    Value::Object(jump)
}

/// Render the full attribution report as a serde_json object.
pub fn render_report(root: &Path, index: &AttributionIndex, report: &SecurityReport) -> Value {
    let mut root_object = json_object();
    root_object.insert("schema_version".to_owned(), json_string("1.0"));
    root_object.insert(
        "repository_root".to_owned(),
        json_string(root.display().to_string()),
    );

    #[derive(Default)]
    struct IssueCounts {
        total: usize,
        attributed: usize,
        resolved_by_hash: usize,
        conflict: usize,
        unattributed: usize,
    }
    let mut counts = IssueCounts::default();

    let mut issues_out = Vec::new();
    for issue in &report.issues {
        let (status, candidates, selected) = index.resolve_issue(issue);
        counts.total += 1;
        match status {
            IssueStatus::Attributed => counts.attributed += 1,
            IssueStatus::ResolvedByHash => counts.resolved_by_hash += 1,
            IssueStatus::Conflict => counts.conflict += 1,
            IssueStatus::Unattributed => counts.unattributed += 1,
        }

        let mut issue_object = json_object();
        issue_object.insert("id".to_owned(), json_string(&issue.issue_id));
        issue_object.insert("severity".to_owned(), json_string(&issue.severity));
        issue_object.insert("rule".to_owned(), json_string(&issue.rule));
        issue_object.insert("artifact".to_owned(), json_string(&issue.artifact));
        issue_object.insert("detail".to_owned(), json_string(&issue.detail));
        issue_object.insert("status".to_owned(), json_string(status.as_str()));

        let candidates_json: Vec<Value> =
            candidates.iter().map(|entry| target_jump(entry)).collect();
        issue_object.insert("candidates".to_owned(), Value::Array(candidates_json));

        match selected {
            Some(entry) => {
                let mut jump = target_jump(entry);
                if let Some(info) = &entry.info {
                    jump_as_object(&mut jump)
                        .insert("artifact_sha256".to_owned(), json_string(&info.sha256));
                    if let Some(build_id) = &info.build_id {
                        jump_as_object(&mut jump)
                            .insert("build_id".to_owned(), json_string(build_id));
                    }
                }
                issue_object.insert("attribution".to_owned(), jump);
            }
            None if status == IssueStatus::Unattributed => {
                push_error(
                    &mut issue_object,
                    ErrorCode::FileNotFound,
                    format!("no build target emits artifact `{}`", issue.artifact),
                );
            }
            None => {
                push_error(
                    &mut issue_object,
                    ErrorCode::DuplicateTarget,
                    format!(
                        "artifact name `{}` is produced by {} targets; provide sha256 or build_id to disambiguate",
                        issue.artifact,
                        candidates.len()
                    ),
                );
            }
        }
        issues_out.push(Value::Object(issue_object));
    }

    let mut counts_object = json_object();
    counts_object.insert("total".to_owned(), Value::Number(counts.total.into()));
    counts_object.insert(
        "attributed".to_owned(),
        Value::Number(counts.attributed.into()),
    );
    counts_object.insert(
        "resolved_by_hash".to_owned(),
        Value::Number(counts.resolved_by_hash.into()),
    );
    counts_object.insert("conflict".to_owned(), Value::Number(counts.conflict.into()));
    counts_object.insert(
        "unattributed".to_owned(),
        Value::Number(counts.unattributed.into()),
    );
    root_object.insert("issue_counts".to_owned(), Value::Object(counts_object));
    root_object.insert("issues".to_owned(), Value::Array(issues_out));
    root_object.insert("artifact_index".to_owned(), render_artifact_index(index));
    Value::Object(root_object)
}

fn jump_as_object(value: &mut Value) -> &mut Map<String, Value> {
    value.as_object_mut().expect("jump is always a JSON object")
}

fn render_artifact_index(index: &AttributionIndex) -> Value {
    let mut artifacts: Vec<Value> = Vec::new();
    for (name, group) in &index.groups {
        let mut artifact_object = json_object();
        artifact_object.insert("artifact_name".to_owned(), json_string(name));
        let distinct_paths = group
            .entries
            .iter()
            .map(|entry| entry.target.artifact.as_str())
            .collect::<std::collections::BTreeSet<_>>()
            .len();
        let name_conflict = distinct_paths > 1 || group.entries.len() > 1;
        artifact_object.insert("name_conflict".to_owned(), Value::Bool(name_conflict));
        let mut conflict_kinds: Vec<Value> = Vec::new();
        if distinct_paths > 1 {
            conflict_kinds.push(json_string("same-artifact-name-different-paths"));
        }
        if group.entries.len() > distinct_paths {
            conflict_kinds.push(json_string("duplicate-target-same-path"));
        }
        artifact_object.insert("conflict_kinds".to_owned(), Value::Array(conflict_kinds));

        let mut target_values = Vec::new();
        for entry in &group.entries {
            let mut target_object = target_jump(entry);
            let object = target_object.as_object_mut().unwrap();
            object.insert(
                "artifact_path".to_owned(),
                json_string(&entry.target.artifact),
            );
            match &entry.info {
                Some(info) => {
                    object.insert("inspected".to_owned(), Value::Bool(true));
                    object.insert("sha256".to_owned(), json_string(&info.sha256));
                    if let Some(build_id) = &info.build_id {
                        object.insert("build_id".to_owned(), json_string(build_id));
                    }
                    object.insert("format".to_owned(), json_string(&info.format));
                    object.insert("architecture".to_owned(), json_string(&info.architecture));
                    object.insert(
                        "embedded_sources".to_owned(),
                        Value::Array(info.embedded_sources.iter().map(json_string).collect()),
                    );
                }
                None => {
                    object.insert("inspected".to_owned(), Value::Bool(false));
                }
            };
            for (code, message) in &entry.errors {
                push_error(object, *code, message.clone());
            }
            target_values.push(target_object);
        }
        artifact_object.insert("targets".to_owned(), Value::Array(target_values));
        artifacts.push(Value::Object(artifact_object));
    }
    Value::Array(artifacts)
}

/// Loaded fixtures bundled for CLI/inspection reuse.
pub struct LoadedFixtures {
    pub manifest: BuildManifest,
    pub report: SecurityReport,
    pub index: AttributionIndex,
    pub root: PathBuf,
}
