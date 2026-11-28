//! Artifact inspection backed by `sha2` and `object`.
//!
//! Everything works on in-memory bytes read from repository fixtures; nothing
//! is executed and no network access is performed.

use object::{Object, ObjectSection};
use sha2::{Digest, Sha256};

use crate::error::{Error, ErrorCode, Result};

/// Information recovered from one artifact file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ArtifactInfo {
    /// Lower-case hex SHA-256 of the file contents.
    pub sha256: String,
    /// GNU/Go build ID when the object format exposes one.
    pub build_id: Option<String>,
    /// Object format label, e.g. `elf64-x86_64`, `macho-x86_64`, `pe-x86_64`.
    pub format: String,
    /// Architecture label, e.g. `x86_64`, `aarch64`.
    pub architecture: String,
    /// Source paths embedded in DWARF debug information, sorted and unique.
    pub embedded_sources: Vec<String>,
}

/// Hex-encode raw bytes using lowercase formatting.
fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from_digit((byte >> 4) as u32, 16).unwrap());
        out.push(char::from_digit((byte & 0x0f) as u32, 16).unwrap());
    }
    out
}

/// Collect source paths referenced by DWARF-related sections.
///
/// The `object` crate exposes raw section data without pulling in a full DWARF
/// parser, so embedded paths are recovered by scanning the debug line string
/// data. Absolute paths and common compiler prefixes are filtered out.
fn find_embedded_sources<'data>(file: &object::read::File<'data, &'data [u8]>) -> Vec<String> {
    let mut found = std::collections::BTreeSet::new();
    for section in file.sections() {
        let name = match section.name() {
            Ok(name) => name,
            Err(_) => continue,
        };
        if !name.starts_with(".debug_") && !name.starts_with("__debug_") {
            continue;
        }
        let data = match section.uncompressed_data() {
            Ok(data) => data,
            Err(_) => continue,
        };
        extract_paths_from_debug_data(&data, &mut found);
    }
    found.into_iter().collect()
}

fn looks_like_source(path: &str) -> bool {
    let known_extensions = [
        ".rs", ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".s", ".S", ".go",
    ];
    known_extensions.iter().any(|ext| path.ends_with(ext))
}

fn extract_paths_from_debug_data(data: &[u8], out: &mut std::collections::BTreeSet<String>) {
    let text = String::from_utf8_lossy(data);
    let mut current = String::new();
    for byte in text.bytes() {
        if byte == 0 || byte == b'\n' || byte == b'\r' {
            flush_candidate(&current, out);
            current.clear();
        } else if byte.is_ascii_graphic()
            || byte == b' '
            || byte == b'/'
            || byte == b'.'
            || byte == b'_'
            || byte == b'-'
        {
            current.push(byte as char);
        } else {
            flush_candidate(&current, out);
            current.clear();
        }
    }
    flush_candidate(&current, out);
}

fn flush_candidate(candidate: &str, out: &mut std::collections::BTreeSet<String>) {
    let trimmed = candidate.trim();
    if trimmed.len() < 3 || !trimmed.contains('/') || !looks_like_source(trimmed) {
        return;
    }
    if trimmed.starts_with("/usr/") || trimmed.starts_with("/rustc/") {
        return;
    }
    out.insert(trimmed.to_owned());
}

/// Inspect raw artifact bytes and return hash, build ID and metadata.
pub fn inspect_bytes(bytes: &[u8], display_path: &str) -> Result<ArtifactInfo> {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let sha256 = hex_lower(&hasher.finalize());

    let file = object::read::File::parse(bytes).map_err(|err| {
        Error::new(
            ErrorCode::UnsupportedObject,
            format!("{display_path}: {err}"),
        )
    })?;

    let format = format!("{:?}", file.format()).to_lowercase();
    let architecture = format!("{:?}", file.architecture()).to_lowercase();
    let build_id = file.build_id().ok().flatten().map(hex_lower);
    let embedded_sources = find_embedded_sources(&file);

    Ok(ArtifactInfo {
        sha256,
        build_id,
        format,
        architecture,
        embedded_sources,
    })
}
