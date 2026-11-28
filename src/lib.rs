//! Build target attribution library.
//!
//! Maps release artifacts to the build targets, link commands and source files
//! declared in repository fixtures, and resolves security findings to the
//! owning project/target. All inputs are repository-local fixtures and all
//! failure modes carry stable error codes (see [`error::ErrorCode`]).

pub mod attribution;
pub mod error;
pub mod inspect;
pub mod model;

use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::attribution::{AttributionIndex, LoadedFixtures};
use crate::error::{Error, ErrorCode, Result};
use crate::model::{BuildManifest, SecurityReport, resolve_under_root};

/// Default fixture locations relative to the repository root.
pub const DEFAULT_MANIFEST: &str = "fixtures/build-manifest.json";
pub const DEFAULT_REPORT: &str = "fixtures/security-report.json";

fn read_json(root: &Path, relative: &str) -> Result<Value> {
    let path = resolve_under_root(root, relative)?;
    let bytes = std::fs::read(&path).map_err(|_| Error::file_not_found(&path))?;
    serde_json::from_slice(&bytes)
        .map_err(|err| Error::new(ErrorCode::InvalidJson, format!("{}: {err}", path.display())))
}

/// Load and validate every fixture and build the attribution index.
pub fn load_fixtures(
    root: &Path,
    manifest_path: &str,
    report_path: &str,
) -> Result<LoadedFixtures> {
    let canonical_root = root
        .canonicalize()
        .map_err(|_| Error::file_not_found(&PathBuf::from(root)))?;
    let manifest = BuildManifest::from_value(read_json(&canonical_root, manifest_path)?)?;
    let report = SecurityReport::from_value(read_json(&canonical_root, report_path)?)?;
    let index = AttributionIndex::build(&canonical_root, &manifest)?;
    Ok(LoadedFixtures {
        manifest,
        report,
        index,
        root: canonical_root,
    })
}

/// Run the full pipeline and return the rendered JSON report.
pub fn attribute(root: &Path, manifest_path: &str, report_path: &str) -> Result<Value> {
    let fixtures = load_fixtures(root, manifest_path, report_path)?;
    Ok(attribution::render_report(
        &fixtures.root,
        &fixtures.index,
        &fixtures.report,
    ))
}
