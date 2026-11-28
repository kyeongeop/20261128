//! Stable error codes for build target attribution.
//!
//! Codes are part of the public contract and must never be renumbered or
//! reused: new failure modes get a new code appended at the end.

use std::fmt;
use std::path::Path;

/// Machine-readable, stable error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    /// A fixture path escapes the repository root.
    PathTraversal = 2001,
    /// A referenced fixture file cannot be read.
    FileNotFound = 2002,
    /// A JSON fixture cannot be parsed.
    InvalidJson = 2003,
    /// A required JSON field is missing or has the wrong type.
    InvalidSchema = 2004,
    /// The same artifact path is produced by more than one target.
    DuplicateTarget = 2005,
    /// An artifact cannot be parsed as a known object format.
    UnsupportedObject = 2006,
    /// A CLI argument is missing, unknown or malformed.
    InvalidArgument = 2007,
}

impl ErrorCode {
    /// Numeric identifier used in reports (`E2001`, ...).
    pub fn code(self) -> &'static str {
        match self {
            ErrorCode::PathTraversal => "E2001",
            ErrorCode::FileNotFound => "E2002",
            ErrorCode::InvalidJson => "E2003",
            ErrorCode::InvalidSchema => "E2004",
            ErrorCode::DuplicateTarget => "E2005",
            ErrorCode::UnsupportedObject => "E2006",
            ErrorCode::InvalidArgument => "E2007",
        }
    }

    /// Human-readable, stable description.
    pub fn description(self) -> &'static str {
        match self {
            ErrorCode::PathTraversal => "fixture path escapes repository root",
            ErrorCode::FileNotFound => "fixture file not found or unreadable",
            ErrorCode::InvalidJson => "fixture is not valid JSON",
            ErrorCode::InvalidSchema => "fixture JSON has an invalid or missing field",
            ErrorCode::DuplicateTarget => "artifact is produced by multiple build targets",
            ErrorCode::UnsupportedObject => "artifact is not a supported object file",
            ErrorCode::InvalidArgument => "invalid command line argument",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code(), self.description())
    }
}

/// Fatal errors raised while loading fixtures or building the attribution.
#[derive(Debug)]
pub struct Error {
    pub code: ErrorCode,
    pub message: String,
}

impl Error {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Error {
            code,
            message: message.into(),
        }
    }

    pub fn path_traversal(path: &Path) -> Self {
        Error::new(
            ErrorCode::PathTraversal,
            format!("path escapes repository root: {}", path.display()),
        )
    }

    pub fn file_not_found(path: &Path) -> Self {
        Error::new(
            ErrorCode::FileNotFound,
            format!("cannot read fixture: {}", path.display()),
        )
    }

    pub fn invalid_schema(message: impl Into<String>) -> Self {
        Error::new(ErrorCode::InvalidSchema, message)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.code, self.message)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;
