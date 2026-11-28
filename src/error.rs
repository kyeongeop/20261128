use std::fmt;

/// Stable error codes. These codes are part of the platform contract and
/// must never be renumbered or reused for a different meaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    /// E1001: invalid command line arguments.
    InvalidArgs,
    /// E1002: fixture root is missing or not a directory.
    FixtureMissing,
    /// E1003: a file inside a fixture could not be read or hashed.
    FileUnreadable,
    /// E1004: build manifest is missing or malformed.
    ManifestInvalid,
    /// E1005: exceptions file is malformed.
    ExceptionsInvalid,
    /// E1006: report could not be written.
    ReportWrite,
}

impl ErrorCode {
    pub fn code(self) -> &'static str {
        match self {
            ErrorCode::InvalidArgs => "E1001",
            ErrorCode::FixtureMissing => "E1002",
            ErrorCode::FileUnreadable => "E1003",
            ErrorCode::ManifestInvalid => "E1004",
            ErrorCode::ExceptionsInvalid => "E1005",
            ErrorCode::ReportWrite => "E1006",
        }
    }
}

#[derive(Debug)]
pub struct AppError {
    pub code: ErrorCode,
    pub message: String,
}

impl AppError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        AppError {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.code(), self.message)
    }
}

impl std::error::Error for AppError {}

pub type Result<T> = std::result::Result<T, AppError>;
