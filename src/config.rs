use std::path::Path;

use serde::Deserialize;

use crate::error::{ErrorCode, PanelError, Result};

/// Operator-supplied policy for the risk panel.
#[derive(Debug, Clone, Deserialize)]
pub struct PolicyConfig {
    /// Directories the loader is allowed to search. Entries may contain
    /// `$ORIGIN`, which is expanded per artifact before comparison.
    #[serde(default)]
    pub allowed_dirs: Vec<String>,
    /// Whether the platform default directories (/lib, /usr/lib, ...) are
    /// treated as allowed even when not listed in `allowed_dirs`.
    #[serde(default = "default_true")]
    pub allow_system_defaults: bool,
    /// Libraries provided by the base OS image; they are not expected to
    /// ship inside the scanned bundle and never raise DLR-MISSING-DEP.
    #[serde(default = "default_system_libs")]
    pub system_libs: Vec<String>,
}

fn default_true() -> bool {
    true
}

fn default_system_libs() -> Vec<String> {
    [
        "libc.so.6",
        "libm.so.6",
        "libdl.so.2",
        "libpthread.so.0",
        "librt.so.1",
        "libgcc_s.so.1",
        "libstdc++.so.6",
        "ld-linux-x86-64.so.2",
        "ld-linux-aarch64.so.1",
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}

impl PolicyConfig {
    pub fn is_system_lib(&self, name: &str) -> bool {
        self.system_libs.iter().any(|lib| lib == name)
    }
}

impl Default for PolicyConfig {
    fn default() -> Self {
        PolicyConfig {
            allowed_dirs: Vec::new(),
            allow_system_defaults: true,
            system_libs: default_system_libs(),
        }
    }
}

impl PolicyConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path).map_err(|err| {
            PanelError::new(
                ErrorCode::Config,
                format!("cannot read config {}: {err}", path.display()),
            )
        })?;
        serde_json::from_str(&raw).map_err(|err| {
            PanelError::new(
                ErrorCode::Config,
                format!("invalid config {}: {err}", path.display()),
            )
        })
    }
}
