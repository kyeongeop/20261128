use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::error::{AppError, ErrorCode, Result};
use crate::manifest::{BuildManifest, MANIFEST_FILE};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    Elf,
    Text,
    Binary,
}

#[derive(Debug, Clone)]
pub struct FileEntry {
    pub path: String,
    pub size: u64,
    pub sha256: String,
    pub mode: u32,
    pub kind: FileKind,
    pub abs_path: PathBuf,
}

#[derive(Debug)]
pub struct Inventory {
    pub root: PathBuf,
    pub manifest: BuildManifest,
    pub files: BTreeMap<String, FileEntry>,
}

pub fn collect(root: &Path) -> Result<Inventory> {
    if !root.is_dir() {
        return Err(AppError::new(
            ErrorCode::FixtureMissing,
            format!("fixture root is missing or not a directory: {}", root.display()),
        ));
    }
    let manifest = BuildManifest::load(root)?;
    let mut files = BTreeMap::new();
    walk(root, root, &mut files)?;
    Ok(Inventory {
        root: root.to_path_buf(),
        manifest,
        files,
    })
}

fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, FileEntry>) -> Result<()> {
    let entries = std::fs::read_dir(dir).map_err(|e| {
        AppError::new(
            ErrorCode::FileUnreadable,
            format!("cannot list {}: {e}", dir.display()),
        )
    })?;
    for entry in entries {
        let entry = entry.map_err(|e| {
            AppError::new(
                ErrorCode::FileUnreadable,
                format!("cannot read entry in {}: {e}", dir.display()),
            )
        })?;
        let path = entry.path();
        let file_type = entry.file_type().map_err(|e| {
            AppError::new(
                ErrorCode::FileUnreadable,
                format!("cannot stat {}: {e}", path.display()),
            )
        })?;
        if file_type.is_dir() {
            walk(root, &path, out)?;
        } else if file_type.is_file() {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            if rel == MANIFEST_FILE {
                continue;
            }
            let entry = hash_file(&path, &rel)?;
            out.insert(rel, entry);
        }
    }
    Ok(())
}

fn hash_file(path: &Path, rel: &str) -> Result<FileEntry> {
    let bytes = std::fs::read(path).map_err(|e| {
        AppError::new(
            ErrorCode::FileUnreadable,
            format!("cannot read {}: {e}", path.display()),
        )
    })?;
    let sha256 = hex_sha256(&bytes);
    let meta = std::fs::metadata(path).map_err(|e| {
        AppError::new(
            ErrorCode::FileUnreadable,
            format!("cannot stat {}: {e}", path.display()),
        )
    })?;
    let mode = unix_mode(&meta);
    let kind = detect_kind(&bytes);
    Ok(FileEntry {
        path: rel.to_string(),
        size: bytes.len() as u64,
        sha256,
        mode,
        kind,
        abs_path: path.to_path_buf(),
    })
}

pub fn hex_sha256(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn detect_kind(bytes: &[u8]) -> FileKind {
    if bytes.starts_with(b"\x7fELF") {
        return FileKind::Elf;
    }
    let sample = &bytes[..bytes.len().min(8192)];
    if sample.contains(&0) {
        return FileKind::Binary;
    }
    if std::str::from_utf8(sample).is_ok() {
        FileKind::Text
    } else {
        FileKind::Binary
    }
}

#[cfg(unix)]
fn unix_mode(meta: &std::fs::Metadata) -> u32 {
    use std::os::unix::fs::MetadataExt;
    meta.mode() & 0o7777
}

#[cfg(not(unix))]
fn unix_mode(_meta: &std::fs::Metadata) -> u32 {
    0o644
}
