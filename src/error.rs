use std::fmt;

pub mod codes {
    pub const INVALID_JSON: &str = "RA0001";
    pub const INVALID_POLICY: &str = "RA0002";
    pub const INVALID_REQUEST: &str = "RA0003";
    pub const INVALID_ARTIFACT: &str = "RA0004";
    pub const IO_FAILURE: &str = "RA0005";
    pub const ARTIFACT_DIGEST_MISMATCH: &str = "RA0006";
    pub const SIGNATURE_DIGEST_MISMATCH: &str = "RA0007";
    pub const SIGNATURE_REVOKED: &str = "RA0008";
    pub const SIGNATURE_NOT_YET_VALID: &str = "RA0009";
    pub const SIGNATURE_EXPIRED: &str = "RA0010";
    pub const PUBLISHER_OUT_OF_SCOPE: &str = "RA0011";
    pub const DUPLICATE_SIGNATURE_ID: &str = "RA0012";
    pub const INSUFFICIENT_SIGNATURES: &str = "RA0013";
    pub const INSUFFICIENT_DISTINCT_PUBLISHERS: &str = "RA0014";
    pub const REQUIRED_PUBLISHER_MISSING: &str = "RA0015";
    pub const NO_MATCHING_POLICY: &str = "RA0016";
    pub const POLICY_DENIED: &str = "RA0017";
    pub const UNSUPPORTED_SCHEMA: &str = "RA0018";
    pub const DUPLICATE_POLICY_ID: &str = "RA0019";
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmissionError {
    pub code: &'static str,
    pub message: String,
}

impl AdmissionError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn with_context(
        code: &'static str,
        context: impl fmt::Display,
        message: impl fmt::Display,
    ) -> Self {
        Self::new(code, format!("{context}: {message}"))
    }
}

impl fmt::Display for AdmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for AdmissionError {}

pub type Result<T> = std::result::Result<T, AdmissionError>;
