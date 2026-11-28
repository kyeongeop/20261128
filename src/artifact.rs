use sha2::{Digest, Sha256};
use std::fmt;
use std::fs;
use std::path::Path;

use crate::error::{AdmissionError, Result, codes};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArtifactFormat {
    Elf,
    MachO,
    Pe,
    Coff,
    Wasm,
    Archive,
    Opaque,
}

impl ArtifactFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Elf => "elf",
            Self::MachO => "macho",
            Self::Pe => "pe",
            Self::Coff => "coff",
            Self::Wasm => "wasm",
            Self::Archive => "archive",
            Self::Opaque => "opaque",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Artifact {
    pub sha256: String,
    pub size: usize,
    pub format: ArtifactFormat,
}

impl Artifact {
    pub fn from_bytes(bytes: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        let digest = hasher.finalize();
        Self {
            sha256: hex_lower(digest.as_slice()),
            size: bytes.len(),
            format: detect_format(bytes),
        }
    }

    pub fn from_path(path: &Path) -> Result<Self> {
        let bytes = fs::read(path).map_err(|error| {
            AdmissionError::with_context(
                codes::IO_FAILURE,
                format!("cannot read artifact {}", path.display()),
                error,
            )
        })?;
        if bytes.is_empty() {
            return Err(AdmissionError::new(
                codes::INVALID_ARTIFACT,
                "artifact must not be empty",
            ));
        }
        Ok(Self::from_bytes(&bytes))
    }
}

pub fn normalize_sha256(value: &str, field: &str) -> Result<String> {
    let digest = value
        .strip_prefix("sha256:")
        .or_else(|| value.strip_prefix("SHA256:"))
        .unwrap_or(value)
        .trim();
    if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(AdmissionError::new(
            codes::INVALID_ARTIFACT,
            format!("{field} must be a 64-character SHA-256 hex digest"),
        ));
    }
    Ok(digest.to_ascii_lowercase())
}

fn detect_format(bytes: &[u8]) -> ArtifactFormat {
    use object::FileKind;

    match FileKind::parse(bytes) {
        Ok(FileKind::Elf32 | FileKind::Elf64) => ArtifactFormat::Elf,
        Ok(
            FileKind::MachOFat32
            | FileKind::MachOFat64
            | FileKind::MachO32
            | FileKind::MachO64,
        ) => ArtifactFormat::MachO,
        Ok(FileKind::Pe32 | FileKind::Pe64) => ArtifactFormat::Pe,
        Ok(FileKind::Coff) => ArtifactFormat::Coff,
        Ok(FileKind::Wasm) => ArtifactFormat::Wasm,
        Ok(FileKind::Archive) => ArtifactFormat::Archive,
        _ => ArtifactFormat::Opaque,
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push_str(&format!("{byte:02x}"));
    }
    output
}

impl fmt::Display for ArtifactFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
