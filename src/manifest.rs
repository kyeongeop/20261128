use serde::Deserialize;

use crate::error::{AppError, ErrorCode, Result};

pub const MANIFEST_FILE: &str = "build-manifest.json";

/// Provenance recorded by the build machine next to the artifacts.
#[derive(Debug, Clone, Deserialize)]
pub struct BuildManifest {
    pub commit: String,
    pub source_digest: String,
    pub builder: String,
    pub toolchain: Toolchain,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct Toolchain {
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub linker: Option<String>,
}

impl BuildManifest {
    pub fn load(dir: &std::path::Path) -> Result<BuildManifest> {
        let path = dir.join(MANIFEST_FILE);
        let raw = std::fs::read_to_string(&path).map_err(|e| {
            AppError::new(
                ErrorCode::ManifestInvalid,
                format!("cannot read {}: {e}", path.display()),
            )
        })?;
        serde_json::from_str(&raw).map_err(|e| {
            AppError::new(
                ErrorCode::ManifestInvalid,
                format!("invalid {}: {e}", path.display()),
            )
        })
    }
}
