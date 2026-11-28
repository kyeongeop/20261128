//! Artifact inspection: path containment, digest and binary summary.

use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use object::read::{File as ObjectFile, FileKind};
use object::{Architecture, Object};
use sha2::{Digest, Sha256};

use crate::error::{
    ARTIFACT_DIGEST, ARTIFACT_MISSING, ARTIFACT_PATH_INVALID, SbomError, SbomResult,
};

#[derive(Debug, Clone)]
pub struct ArtifactSummary {
    pub relative_path: String,
    pub file_name: String,
    pub size: u64,
    pub sha256: String,
    pub format: String,
    pub architecture: String,
    pub bom_ref: String,
}

pub fn safe_join(root: &Path, relative: &Path) -> SbomResult<PathBuf> {
    if relative.as_os_str().is_empty() {
        return Err(SbomError::new(
            ARTIFACT_PATH_INVALID,
            "artifact path must not be empty",
        ));
    }
    let mut joined = PathBuf::new();
    for component in relative.components() {
        match component {
            Component::Normal(part) => joined.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(SbomError::new(
                    ARTIFACT_PATH_INVALID,
                    format!(
                        "artifact path `{}` escapes the artifact root",
                        relative.display()
                    ),
                ));
            }
        }
    }
    let full = root.join(&joined);
    let canonical = full
        .canonicalize()
        .map_err(|err| SbomError::io(ARTIFACT_MISSING, "artifact not found", err))?;
    let canonical_root = root.canonicalize().map_err(|err| {
        SbomError::io(
            ARTIFACT_PATH_INVALID,
            "artifact root is not a readable directory",
            err,
        )
    })?;
    if !canonical.starts_with(&canonical_root) {
        return Err(SbomError::new(
            ARTIFACT_PATH_INVALID,
            format!(
                "artifact path `{}` resolves outside the artifact root",
                relative.display()
            ),
        ));
    }
    Ok(canonical)
}

fn file_name_of(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "artifact".to_owned())
}

fn is_gzip(head: &[u8]) -> bool {
    head.len() >= 2 && head[0] == 0x1f && head[1] == 0x8b
}

fn is_wasm(head: &[u8]) -> bool {
    head.len() >= 8 && &head[0..4] == b"\0asm" && head[4..8] == [0x01, 0x00, 0x00, 0x00]
}

fn format_name(kind: FileKind) -> &'static str {
    match kind {
        FileKind::Archive => "ar",
        FileKind::Coff | FileKind::CoffBig | FileKind::CoffImport => "coff",
        FileKind::DyldCache
        | FileKind::MachO32
        | FileKind::MachO64
        | FileKind::MachOFat32
        | FileKind::MachOFat64 => "macho",
        FileKind::Elf32 | FileKind::Elf64 => "elf",
        FileKind::Pe32 | FileKind::Pe64 => "pe",
        FileKind::Wasm => "wasm",
        FileKind::Xcoff32 | FileKind::Xcoff64 => "xcoff",
        _ => "data",
    }
}

fn architecture_name(arch: Architecture) -> String {
    match arch {
        Architecture::Unknown => "unknown".to_owned(),
        other => format!("{other:?}").to_lowercase(),
    }
}

pub fn inspect(relative_path: &Path, full_path: &Path) -> SbomResult<ArtifactSummary> {
    let metadata = fs::metadata(full_path)
        .map_err(|err| SbomError::io(ARTIFACT_MISSING, "artifact not found", err))?;
    if !metadata.is_file() {
        return Err(SbomError::new(
            ARTIFACT_PATH_INVALID,
            format!(
                "artifact `{}` is not a regular file",
                relative_path.display()
            ),
        ));
    }
    let mut file = fs::File::open(full_path)
        .map_err(|err| SbomError::io(ARTIFACT_DIGEST, "cannot open artifact", err))?;
    let mut hasher = Sha256::new();
    let mut head = [0u8; 16];
    let mut head_filled = 0usize;
    let mut chunk = [0u8; 8 * 1024];
    loop {
        let read = file
            .read(&mut chunk)
            .map_err(|err| SbomError::io(ARTIFACT_DIGEST, "cannot read artifact", err))?;
        if read == 0 {
            break;
        }
        if head_filled < head.len() {
            let take = (read).min(head.len() - head_filled);
            head[head_filled..head_filled + take].copy_from_slice(&chunk[..take]);
            head_filled += take;
        }
        hasher.update(&chunk[..read]);
    }
    let digest = hex_encode(hasher.finalize().as_ref());

    let bytes = fs::read(full_path)
        .map_err(|err| SbomError::io(ARTIFACT_DIGEST, "cannot read artifact header", err))?;
    let (format, architecture) = if is_gzip(&bytes) {
        ("gzip".to_owned(), "unknown".to_owned())
    } else if is_wasm(&bytes) {
        let architecture = ObjectFile::parse(bytes.as_slice())
            .map(|parsed| architecture_name(parsed.architecture()))
            .unwrap_or_else(|_| "unknown".to_owned());
        ("wasm".to_owned(), architecture)
    } else if bytes.len() >= 16 {
        match FileKind::parse(bytes.as_slice()) {
            Ok(kind) => {
                let format = format_name(kind).to_owned();
                let architecture = ObjectFile::parse(bytes.as_slice())
                    .map(|parsed| architecture_name(parsed.architecture()))
                    .unwrap_or_else(|_| "unknown".to_owned());
                (format, architecture)
            }
            Err(_) => ("data".to_owned(), "unknown".to_owned()),
        }
    } else {
        ("data".to_owned(), "unknown".to_owned())
    };

    let relative = relative_path.to_string_lossy().into_owned();
    let bom_ref = format!("artifact:{}", digest);
    Ok(ArtifactSummary {
        bom_ref,
        relative_path: relative,
        file_name: file_name_of(relative_path),
        size: metadata.len(),
        sha256: digest,
        format,
        architecture,
    })
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}
