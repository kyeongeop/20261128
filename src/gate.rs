//! Package scanning and gate evaluation.

use std::fs;
use std::io;
use std::path::Path;

use crate::inspect::inspect_file;
use crate::model::GateReport;

/// Scan a release package directory (non-recursive) and evaluate every
/// recognized target. IO failures and unparsable targets are hard errors.
pub fn scan_package(package_dir: &Path) -> io::Result<GateReport> {
    let mut entries: Vec<_> = fs::read_dir(package_dir)?
        .collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|e| e.file_name());

    let mut targets = Vec::new();
    for entry in entries {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let rel_path = entry.file_name().to_string_lossy().into_owned();
        if let Some(report) = inspect_file(&path, &rel_path)? {
            targets.push(report);
        }
    }

    Ok(GateReport {
        package: package_dir.display().to_string(),
        targets,
    })
}
