use std::collections::BTreeMap;
use std::path::Path;

use serde::Serialize;

use crate::config::PolicyConfig;
use crate::elfmeta::hex_sha256;
use crate::graph::{self, ArtifactIndex, DepNode};
use crate::risk::{self, Risk};

#[derive(Debug, Serialize)]
pub struct ArtifactReport {
    pub path: String,
    pub sha256: String,
    pub is_executable: bool,
    pub soname: Option<String>,
    pub needed: Vec<String>,
    pub rpath: Vec<String>,
    pub runpath: Vec<String>,
    pub dependencies: Vec<DepNode>,
    pub risks: Vec<Risk>,
}

#[derive(Debug, Serialize)]
pub struct Summary {
    pub artifacts: usize,
    pub risks: usize,
    pub by_code: BTreeMap<String, usize>,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub tool: String,
    pub schema_version: u32,
    pub root: String,
    pub artifacts: Vec<ArtifactReport>,
    pub summary: Summary,
    /// SHA-256 over the canonical JSON of everything above, for tamper
    /// evidence when the panel archives reports.
    pub digest: String,
}

pub fn build(root: &Path, config: &PolicyConfig) -> crate::error::Result<Report> {
    let root = std::fs::canonicalize(root).map_err(|err| {
        crate::error::PanelError::new(
            crate::error::ErrorCode::Io,
            format!("cannot resolve root {}: {err}", root.display()),
        )
    })?;
    let index = ArtifactIndex::scan(&root)?;
    let mut artifacts = Vec::new();
    let mut by_code: BTreeMap<String, usize> = BTreeMap::new();
    let mut risk_total = 0usize;
    for meta in &index.artifacts {
        let dependencies = graph::build_chain(&index, meta);
        let mut risks = Vec::new();
        let own_dirs = graph::search_dirs_for(meta, &[]);
        risk::evaluate_dirs(config, None, &own_dirs, &mut risks);
        risk::evaluate_missing(config, &dependencies, &mut risks);
        for r in &risks {
            *by_code.entry(r.code.as_str().to_string()).or_insert(0) += 1;
        }
        risk_total += risks.len();
        artifacts.push(ArtifactReport {
            path: meta.path.to_string_lossy().into_owned(),
            sha256: meta.sha256.clone(),
            is_executable: meta.is_executable,
            soname: meta.soname.clone(),
            needed: meta.needed.clone(),
            rpath: meta.rpath.clone(),
            runpath: meta.runpath.clone(),
            dependencies,
            risks,
        });
    }
    let summary = Summary {
        artifacts: artifacts.len(),
        risks: risk_total,
        by_code,
    };
    let mut report = Report {
        tool: "rpath-risk".to_string(),
        schema_version: 1,
        root: root.to_string_lossy().into_owned(),
        artifacts,
        summary,
        digest: String::new(),
    };
    let canonical = serde_json::to_vec(&report).unwrap_or_default();
    report.digest = hex_sha256(&canonical);
    Ok(report)
}
