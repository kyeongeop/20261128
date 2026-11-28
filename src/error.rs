//! Stable error codes for provenance verification.
//!
//! Codes are part of the release-platform contract. Existing values must not
//! be renumbered or reused; new failure modes append new codes.

use std::fmt;
use std::io;

pub const RELEASE_PARSE: u32 = 1001;
pub const RELEASE_MALFORMED: u32 = 1002;
pub const PROVENANCE_READ: u32 = 1003;
pub const PROVENANCE_PARSE: u32 = 1004;
pub const PROVENANCE_UNKNOWN_FORMAT: u32 = 1005;
pub const PROVENANCE_FIELD_MISSING: u32 = 1006;
pub const PROVENANCE_DIGEST_INVALID: u32 = 1007;
pub const ARTIFACT_READ: u32 = 1008;
pub const ARTIFACT_DIGEST_MISMATCH: u32 = 1009;
pub const MATERIAL_UNRESOLVED: u32 = 1010;
pub const MATERIAL_DIGEST_MISMATCH: u32 = 1011;
pub const BUILDER_MISMATCH: u32 = 1012;
pub const BUILDER_NOT_TRUSTED: u32 = 1013;
pub const REPORT_WRITE: u32 = 1014;
pub const USAGE: u32 = 1015;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvenanceError {
    pub code: u32,
    pub message: String,
}

impl ProvenanceError {
    pub fn new(code: u32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn io(code: u32, what: &str, err: io::Error) -> Self {
        Self::new(code, format!("{what}: {err}"))
    }

    pub fn code_label(&self) -> String {
        format!("PV-E{:04}", self.code)
    }
}

impl fmt::Display for ProvenanceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PV-E{:04}: {}", self.code, self.message)
    }
}

impl std::error::Error for ProvenanceError {}

pub type ProvenanceResult<T> = Result<T, ProvenanceError>;
