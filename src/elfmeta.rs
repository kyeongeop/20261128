use std::path::{Path, PathBuf};

use object::read::elf::{Dyn, ProgramHeader};
use object::read::StringTable;
use object::Endianness;
use sha2::{Digest, Sha256};

use crate::error::{ErrorCode, PanelError, Result};

/// Static metadata extracted from one ELF artifact.
#[derive(Debug, Clone)]
pub struct ElfMeta {
    pub path: PathBuf,
    /// Hex-encoded SHA-256 of the raw file bytes (artifact identity).
    pub sha256: String,
    pub is_executable: bool,
    pub soname: Option<String>,
    pub needed: Vec<String>,
    /// Raw DT_RPATH value, split on ':' with empty entries preserved.
    pub rpath: Vec<String>,
    /// Raw DT_RUNPATH value, split on ':' with empty entries preserved.
    pub runpath: Vec<String>,
}

fn split_paths(raw: &str) -> Vec<String> {
    if raw.is_empty() {
        return Vec::new();
    }
    raw.split(':').map(|part| part.to_string()).collect()
}

pub fn inspect(path: &Path) -> Result<ElfMeta> {
    let bytes = std::fs::read(path).map_err(|err| {
        PanelError::new(
            ErrorCode::Io,
            format!("cannot read {}: {err}", path.display()),
        )
    })?;
    let sha256 = hex_sha256(&bytes);
    parse(path, &bytes, sha256)
}

pub fn hex_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn parse(path: &Path, bytes: &[u8], sha256: String) -> Result<ElfMeta> {
    let parse_err =
        |detail: &str| PanelError::new(ErrorCode::Parse, format!("{}: {detail}", path.display()));
    if bytes.len() < 4 || &bytes[0..4] != b"\x7fELF" {
        return Err(parse_err("not an ELF file"));
    }
    match bytes[4] {
        1 => parse_with::<object::elf::FileHeader32<Endianness>>(path, bytes, sha256),
        2 => parse_with::<object::elf::FileHeader64<Endianness>>(path, bytes, sha256),
        _ => Err(parse_err("unknown ELF class")),
    }
}

fn parse_with<H>(path: &Path, bytes: &[u8], sha256: String) -> Result<ElfMeta>
where
    H: object::read::elf::FileHeader<Endian = Endianness>,
{
    let parse_err =
        |detail: String| PanelError::new(ErrorCode::Parse, format!("{}: {detail}", path.display()));
    let header: &H = H::parse(bytes).map_err(|err| parse_err(err.to_string()))?;
    let endian = header.endian().unwrap_or(Endianness::Little);
    let is_executable = header.e_type(endian) == object::elf::ET_EXEC
        || header.e_type(endian) == object::elf::ET_DYN && header.e_entry(endian).into() != 0;
    let segments = header
        .program_headers(endian, bytes)
        .map_err(|err| parse_err(err.to_string()))?;
    let mut needed = Vec::new();
    let mut soname = None;
    let mut rpath = Vec::new();
    let mut runpath = Vec::new();
    for segment in segments {
        if segment.p_type(endian) != object::elf::PT_DYNAMIC {
            continue;
        }
        let dyns: &[H::Dyn] = segment
            .dynamic(endian, bytes)
            .map_err(|err| parse_err(err.to_string()))?
            .unwrap_or(&[]);
        let strtab_addr = dyns
            .iter()
            .find(|d| d.tag32(endian) == Some(object::elf::DT_STRTAB))
            .map(|d| d.d_val(endian).into());
        let strsz = dyns
            .iter()
            .find(|d| d.tag32(endian) == Some(object::elf::DT_STRSZ))
            .map(|d| d.d_val(endian).into());
        let (Some(strtab_addr), Some(_strsz)) = (strtab_addr, strsz) else {
            continue;
        };
        let strtab_data = find_strtab::<H>(header, segments, endian, bytes, strtab_addr)
            .ok_or_else(|| parse_err("DT_STRTAB not backed by a loadable segment".into()))?;
        let strings = StringTable::new(strtab_data, 0, strtab_data.len() as u64);
        for dyn_ent in dyns {
            let Some(tag) = dyn_ent.tag32(endian) else {
                continue;
            };
            let read_str = |offset: u64| -> String {
                strings
                    .get(offset as u32)
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .unwrap_or_default()
            };
            match tag {
                object::elf::DT_NEEDED => needed.push(read_str(dyn_ent.d_val(endian).into())),
                object::elf::DT_SONAME => soname = Some(read_str(dyn_ent.d_val(endian).into())),
                object::elf::DT_RPATH => {
                    rpath = split_paths(&read_str(dyn_ent.d_val(endian).into()))
                }
                object::elf::DT_RUNPATH => {
                    runpath = split_paths(&read_str(dyn_ent.d_val(endian).into()))
                }
                _ => {}
            }
        }
    }
    Ok(ElfMeta {
        path: path.to_path_buf(),
        sha256,
        is_executable,
        soname,
        needed,
        rpath,
        runpath,
    })
}

fn find_strtab<'a, H>(
    _header: &H,
    segments: &[H::ProgramHeader],
    endian: Endianness,
    bytes: &'a [u8],
    vaddr: u64,
) -> Option<&'a [u8]>
where
    H: object::read::elf::FileHeader<Endian = Endianness>,
{
    for segment in segments {
        if segment.p_type(endian) != object::elf::PT_LOAD {
            continue;
        }
        let seg_vaddr: u64 = segment.p_vaddr(endian).into();
        let seg_size: u64 = segment.p_filesz(endian).into();
        if vaddr >= seg_vaddr && vaddr < seg_vaddr.saturating_add(seg_size) {
            let file_off: u64 = segment.p_offset(endian).into();
            let start = (file_off + (vaddr - seg_vaddr)) as usize;
            let end = (file_off + seg_size) as usize;
            return bytes.get(start..end);
        }
    }
    None
}
