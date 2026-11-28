//! Artifact inspection: size, SHA-256, and `object` format metadata.

use std::fs;
use std::path::Path;

use object::read::{File as ObjectFile, FileKind};
use object::{Architecture, Object};

use crate::digest::sha256_bytes;
use crate::error::{ARTIFACT_READ, ProvenanceError, ProvenanceResult};
use crate::model::ArtifactEvidence;

pub fn inspect_artifact(path: &Path, display_path: &str) -> ProvenanceResult<ArtifactEvidence> {
    let metadata = fs::metadata(path)
        .map_err(|err| ProvenanceError::io(ARTIFACT_READ, "cannot stat artifact", err))?;
    if !metadata.is_file() {
        return Err(ProvenanceError::new(
            ARTIFACT_READ,
            format!("artifact `{display_path}` is not a regular file"),
        ));
    }
    let bytes = fs::read(path)
        .map_err(|err| ProvenanceError::io(ARTIFACT_READ, "cannot read artifact", err))?;
    let (format, architecture) = describe(&bytes);
    Ok(ArtifactEvidence {
        path: display_path.to_owned(),
        file_name: path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "artifact".to_owned()),
        size: metadata.len(),
        sha256: sha256_bytes(&bytes),
        format,
        architecture,
    })
}

fn describe(bytes: &[u8]) -> (String, String) {
    if bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b {
        return ("gzip".to_owned(), "unknown".to_owned());
    }
    if bytes.len() >= 8 && &bytes[..4] == b"\0asm" && bytes[4..8] == [0x01, 0x00, 0x00, 0x00] {
        return ("wasm".to_owned(), "wasm32".to_owned());
    }
    match FileKind::parse(bytes) {
        Ok(kind) => {
            let architecture = ObjectFile::parse(bytes)
                .map(|file| architecture_name(file.architecture()))
                .unwrap_or_else(|_| "unknown".to_owned());
            (format_name(kind).to_owned(), architecture)
        }
        Err(_) => ("data".to_owned(), "unknown".to_owned()),
    }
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
        FileKind::Xcoff32 | FileKind::Xcoff64 => "xcoff",
        _ => "data",
    }
}

fn architecture_name(architecture: Architecture) -> String {
    match architecture {
        Architecture::Unknown => "unknown".to_owned(),
        other => format!("{other:?}").to_ascii_lowercase(),
    }
}
