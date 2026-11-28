//! Stable error codes for the release SBOM feature.
//!
//! The numeric `code` values are part of the platform contract. Existing codes
//! must never be renumbered or reused; new failure modes only append codes.

use std::fmt;
use std::io;

pub const REQUEST_PARSE: u32 = 1001;
pub const REQUEST_MALFORMED: u32 = 1002;
pub const PROJECT_INVALID: u32 = 1003;
pub const PACKAGE_INVALID: u32 = 1004;
pub const PACKAGE_DUPLICATE: u32 = 1005;
pub const BUILD_CONFIG_INVALID: u32 = 1006;
pub const ARTIFACT_PATH_INVALID: u32 = 1007;
pub const ARTIFACT_MISSING: u32 = 1008;
pub const ARTIFACT_DIGEST: u32 = 1009;
pub const SBOM_WRITE: u32 = 1010;
pub const SBOM_UPLOAD: u32 = 1011;

#[derive(Debug)]
pub struct SbomError {
    pub code: u32,
    pub message: String,
}

impl SbomError {
    pub fn new(code: u32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn io(code: u32, what: &str, err: io::Error) -> Self {
        Self::new(code, format!("{what}: {err}"))
    }
}

impl fmt::Display for SbomError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SBOM-E{:04}: {}", self.code, self.message)
    }
}

impl std::error::Error for SbomError {}

pub type SbomResult<T> = Result<T, SbomError>;
