use std::fmt;

/// Stable operational error codes. Do not renumber or rename: external
/// dashboards and CI gates match on these strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub enum ErrorCode {
    /// An artifact path could not be read from disk.
    #[serde(rename = "DLE-IO")]
    Io,
    /// A file is not a parseable ELF object.
    #[serde(rename = "DLE-PARSE")]
    Parse,
    /// The allowed-directories configuration is invalid.
    #[serde(rename = "DLE-CONFIG")]
    Config,
    /// CLI usage error.
    #[serde(rename = "DLE-USAGE")]
    Usage,
}

impl ErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            ErrorCode::Io => "DLE-IO",
            ErrorCode::Parse => "DLE-PARSE",
            ErrorCode::Config => "DLE-CONFIG",
            ErrorCode::Usage => "DLE-USAGE",
        }
    }

    /// Stable process exit code associated with this error.
    pub fn exit_code(self) -> i32 {
        match self {
            ErrorCode::Usage => 64,
            ErrorCode::Io | ErrorCode::Parse | ErrorCode::Config => 2,
        }
    }
}

#[derive(Debug)]
pub struct PanelError {
    pub code: ErrorCode,
    pub message: String,
}

impl PanelError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        PanelError {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for PanelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for PanelError {}

impl From<std::io::Error> for PanelError {
    fn from(err: std::io::Error) -> Self {
        PanelError::new(ErrorCode::Io, err.to_string())
    }
}

pub type Result<T> = std::result::Result<T, PanelError>;
