use std::path::{Component, Path, PathBuf};

use serde::Serialize;

use crate::config::PolicyConfig;
use crate::graph::{expand_origin, DepNode, SearchDir, SearchSource, SYSTEM_DEFAULT_DIRS};

/// Stable risk codes. Do not renumber or rename: external dashboards and
/// CI gates match on these strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum RiskCode {
    /// Empty RPATH/RUNPATH entry: the loader searches the process CWD.
    #[serde(rename = "DLR-EMPTY-PATH")]
    EmptyPathEntry,
    /// Relative search directory: resolves against the process CWD.
    #[serde(rename = "DLR-RELATIVE-PATH")]
    RelativePath,
    /// Search directory outside the configured allowed directories.
    #[serde(rename = "DLR-DIR-NOT-ALLOWED")]
    DirNotAllowed,
    /// A DT_NEEDED entry could not be resolved inside the scanned root.
    #[serde(rename = "DLR-MISSING-DEP")]
    MissingDependency,
}

impl RiskCode {
    pub fn as_str(self) -> &'static str {
        match self {
            RiskCode::EmptyPathEntry => "DLR-EMPTY-PATH",
            RiskCode::RelativePath => "DLR-RELATIVE-PATH",
            RiskCode::DirNotAllowed => "DLR-DIR-NOT-ALLOWED",
            RiskCode::MissingDependency => "DLR-MISSING-DEP",
        }
    }

    pub fn severity(self) -> &'static str {
        match self {
            RiskCode::EmptyPathEntry | RiskCode::DirNotAllowed => "high",
            RiskCode::RelativePath | RiskCode::MissingDependency => "medium",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Risk {
    pub code: RiskCode,
    pub severity: String,
    pub message: String,
    /// Dependency edge that triggered the risk, when applicable.
    pub dependency: Option<String>,
    /// Offending raw path entry, when applicable.
    pub entry: Option<String>,
    /// Which object contributed the entry (self, ancestor name, system).
    pub source: String,
}

fn risk(
    code: RiskCode,
    message: String,
    dep: Option<&str>,
    entry: Option<&str>,
    src: String,
) -> Risk {
    Risk {
        code,
        severity: code.severity().to_string(),
        message,
        dependency: dep.map(str::to_string),
        entry: entry.map(str::to_string),
        source: src,
    }
}

/// Lexically normalize a path: resolve `.` and `..` without touching disk.
pub fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn is_under(path: &Path, dir: &Path) -> bool {
    path == dir || path.starts_with(dir)
}

fn source_label(dir: &SearchDir) -> String {
    match &dir.source {
        SearchSource::Rpath => "rpath".to_string(),
        SearchSource::RpathAncestor(name) => format!("rpath of ancestor {name}"),
        SearchSource::Runpath => "runpath".to_string(),
        SearchSource::SystemDefault => "system default".to_string(),
    }
}

/// Evaluate the search directories of one dependency edge against policy.
pub fn evaluate_dirs(
    config: &PolicyConfig,
    dep_name: Option<&str>,
    dirs: &[SearchDir],
    risks: &mut Vec<Risk>,
) {
    for dir in dirs {
        let src = source_label(dir);
        if dir.raw.is_empty() {
            risks.push(risk(
                RiskCode::EmptyPathEntry,
                format!(
                    "empty entry in {src} makes the loader search the process working directory"
                ),
                dep_name,
                Some(""),
                src,
            ));
            continue;
        }
        let Some(resolved) = &dir.resolved else {
            continue;
        };
        let resolved_path = normalize(Path::new(resolved));
        if !resolved_path.is_absolute() {
            risks.push(risk(
                RiskCode::RelativePath,
                format!("relative search directory {resolved:?} resolves against the process working directory"),
                dep_name,
                Some(&dir.raw),
                src,
            ));
            continue;
        }
        if matches!(dir.source, SearchSource::SystemDefault) && config.allow_system_defaults {
            continue;
        }
        let origin_dir = dir.origin_dir.as_deref().map(Path::new);
        let allowed = config.allowed_dirs.iter().any(|allowed_dir| {
            let expanded = match origin_dir {
                Some(origin) => expand_origin(allowed_dir, origin),
                None => allowed_dir.clone(),
            };
            let expanded = normalize(Path::new(&expanded));
            expanded.is_absolute() && is_under(&resolved_path, &expanded)
        }) || (config.allow_system_defaults
            && SYSTEM_DEFAULT_DIRS
                .iter()
                .any(|sys| is_under(&resolved_path, Path::new(sys))));
        if !allowed {
            risks.push(risk(
                RiskCode::DirNotAllowed,
                format!(
                    "search directory {resolved} is outside the configured allowed directories"
                ),
                dep_name,
                Some(&dir.raw),
                src,
            ));
        }
    }
}

/// Record a risk for a direct dependency that is not shipped in the bundle.
pub fn evaluate_missing(config: &PolicyConfig, nodes: &[DepNode], risks: &mut Vec<Risk>) {
    for node in nodes {
        if node.resolved_path.is_none() && !config.is_system_lib(&node.name) {
            risks.push(risk(
                RiskCode::MissingDependency,
                format!(
                    "dependency {} was not found among the scanned artifacts",
                    node.name
                ),
                Some(&node.name),
                None,
                "needed".to_string(),
            ));
        }
    }
}
