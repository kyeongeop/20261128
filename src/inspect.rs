//! Per-file target classification and hardening checks.

use std::fs;
use std::io;
use std::path::Path;

use object::read::archive::ArchiveFile;
use object::read::elf::{Dyn as _, ElfFile, FileHeader, ProgramHeader as _};
use object::{FileKind, Object, ObjectSymbol};
use sha2::{Digest, Sha256};

use crate::model::{CheckId, CheckResult, CheckStatus, TargetKind, TargetReport};

const STACK_PROTECTOR_SYMBOLS: [&str; 2] = ["__stack_chk_fail", "__stack_chk_guard"];

/// Inspect one package member. Returns `Ok(None)` for files that are not
/// gate targets (neither ELF nor `ar` archive).
pub fn inspect_file(path: &Path, rel_path: &str) -> io::Result<Option<TargetReport>> {
    let data = fs::read(path)?;
    let kind = match FileKind::parse(data.as_slice()) {
        Ok(kind) => kind,
        Err(_) => return Ok(None),
    };
    let sha256 = hex_sha256(&data);
    let size = data.len() as u64;
    match kind {
        FileKind::Elf32 | FileKind::Elf64 => {
            let report = inspect_elf(&data, rel_path, size, sha256).map_err(|err| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("failed to parse ELF target {rel_path}: {err}"),
                )
            })?;
            Ok(report)
        }
        FileKind::Archive => {
            let report = inspect_archive(&data, rel_path, size, sha256).map_err(|err| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("failed to parse archive target {rel_path}: {err}"),
                )
            })?;
            Ok(Some(report))
        }
        _ => Ok(None),
    }
}

fn hex_sha256(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn inspect_elf(
    data: &[u8],
    rel_path: &str,
    size: u64,
    sha256: String,
) -> Result<Option<TargetReport>, object::Error> {
    match object::File::parse(data)? {
        object::File::Elf32(elf) => inspect_elf_file(&elf, data, rel_path, size, sha256),
        object::File::Elf64(elf) => inspect_elf_file(&elf, data, rel_path, size, sha256),
        _ => Ok(None),
    }
}

fn inspect_elf_file<Elf>(
    elf: &ElfFile<'_, Elf>,
    data: &[u8],
    rel_path: &str,
    size: u64,
    sha256: String,
) -> Result<Option<TargetReport>, object::Error>
where
    Elf: FileHeader,
{
    let endian = elf.endian();
    let headers = elf.elf_program_headers();
    let e_type = elf.elf_header().e_type(endian);
    let has_interp = headers
        .iter()
        .any(|h| h.p_type(endian) == object::elf::PT_INTERP);

    let kind = match e_type {
        object::elf::ET_EXEC => TargetKind::Executable,
        object::elf::ET_DYN if has_interp => TargetKind::Executable,
        object::elf::ET_DYN => TargetKind::SharedLibrary,
        // Relocatable objects and cores are not release targets on their own.
        _ => return Ok(None),
    };

    let pie = match kind {
        TargetKind::Executable => {
            if e_type == object::elf::ET_DYN {
                check(CheckId::Pie, CheckStatus::Pass, "PIE executable (ET_DYN)")
            } else {
                check(CheckId::Pie, CheckStatus::Fail, "non-PIE executable (ET_EXEC)")
            }
        }
        TargetKind::SharedLibrary => check(
            CheckId::Pie,
            CheckStatus::Pass,
            "position-independent shared object (ET_DYN)",
        ),
        TargetKind::StaticLibrary => unreachable!(),
    };

    let nx = match headers
        .iter()
        .find(|h| h.p_type(endian) == object::elf::PT_GNU_STACK)
    {
        Some(stack) if stack.p_flags(endian) & object::elf::PF_X != 0 => {
            check(CheckId::Nx, CheckStatus::Fail, "PT_GNU_STACK is executable")
        }
        Some(_) => check(CheckId::Nx, CheckStatus::Pass, "PT_GNU_STACK is non-executable"),
        None => check(
            CheckId::Nx,
            CheckStatus::Unknown,
            "no PT_GNU_STACK segment; stack executability not marked",
        ),
    };

    let relro = if headers
        .iter()
        .any(|h| h.p_type(endian) == object::elf::PT_GNU_RELRO)
    {
        check(CheckId::Relro, CheckStatus::Pass, "PT_GNU_RELRO segment present")
    } else {
        check(CheckId::Relro, CheckStatus::Fail, "no PT_GNU_RELRO segment")
    };

    let bind_now = match dynamic_flags::<Elf>(elf, data) {
        Some((flags, flags_1)) => {
            if flags & object::elf::DF_BIND_NOW != 0 || flags_1 & object::elf::DF_1_NOW != 0 {
                check(CheckId::BindNow, CheckStatus::Pass, "BIND_NOW dynamic flag set")
            } else {
                check(
                    CheckId::BindNow,
                    CheckStatus::Fail,
                    "BIND_NOW not set (lazy binding)",
                )
            }
        }
        None => check(
            CheckId::BindNow,
            CheckStatus::Unknown,
            "no PT_DYNAMIC segment; binding mode not recorded",
        ),
    };

    let mut evidence = Vec::new();
    let mut symbol_count = 0usize;
    for symbol in elf.dynamic_symbols() {
        symbol_count += 1;
        if let Ok(name) = symbol.name() {
            collect_symbol_evidence(name, &mut evidence);
        }
    }
    let symbols = symbol_check(symbol_count, evidence);

    Ok(Some(build_report(
        rel_path,
        kind,
        size,
        sha256,
        vec![pie, nx, relro, bind_now, symbols],
    )))
}

/// Read `DT_FLAGS` / `DT_FLAGS_1` from the `PT_DYNAMIC` segment.
/// Returns `None` when the file has no dynamic segment.
fn dynamic_flags<Elf>(elf: &ElfFile<'_, Elf>, data: &[u8]) -> Option<(u32, u32)>
where
    Elf: FileHeader,
{
    let endian = elf.endian();
    let segment = elf
        .elf_program_headers()
        .iter()
        .find(|h| h.p_type(endian) == object::elf::PT_DYNAMIC)?;
    let offset: u64 = segment.p_offset(endian).into();
    let filesz: u64 = segment.p_filesz(endian).into();
    let count = filesz as usize / std::mem::size_of::<Elf::Dyn>();
    let bytes = data.get(offset as usize..)?;
    let (entries, _) = object::slice_from_bytes::<Elf::Dyn>(bytes, count).ok()?;
    let mut flags = 0u32;
    let mut flags_1 = 0u32;
    for entry in entries {
        match entry.tag32(endian) {
            Some(object::elf::DT_NULL) => break,
            Some(object::elf::DT_FLAGS) => flags |= entry.val32(endian).unwrap_or(0),
            Some(object::elf::DT_FLAGS_1) => flags_1 |= entry.val32(endian).unwrap_or(0),
            _ => {}
        }
    }
    Some((flags, flags_1))
}

fn inspect_archive(
    data: &[u8],
    rel_path: &str,
    size: u64,
    sha256: String,
) -> Result<TargetReport, object::Error> {
    let archive = ArchiveFile::parse(data)?;
    let mut evidence = Vec::new();
    let mut symbol_count = 0usize;
    let mut members = 0usize;
    for member in archive.members() {
        let member = member?;
        members += 1;
        let member_data = member.data(data)?;
        let Ok(object) = object::File::parse(member_data) else {
            continue;
        };
        for symbol in object.symbols() {
            symbol_count += 1;
            if let Ok(name) = symbol.name() {
                collect_symbol_evidence(name, &mut evidence);
            }
        }
    }
    let symbols = if members == 0 {
        check(
            CheckId::Symbols,
            CheckStatus::Unknown,
            "archive has no members to inspect",
        )
    } else {
        symbol_check(symbol_count, evidence)
    };
    let not_applicable = |id: CheckId| {
        check(
            id,
            CheckStatus::Unknown,
            "not applicable to static archives (link-time property)",
        )
    };
    Ok(build_report(
        rel_path,
        TargetKind::StaticLibrary,
        size,
        sha256,
        vec![
            not_applicable(CheckId::Pie),
            not_applicable(CheckId::Nx),
            not_applicable(CheckId::Relro),
            not_applicable(CheckId::BindNow),
            symbols,
        ],
    ))
}

fn collect_symbol_evidence(name: &str, evidence: &mut Vec<String>) {
    if STACK_PROTECTOR_SYMBOLS.contains(&name) {
        push_unique(evidence, format!("stack-protector:{name}"));
    }
    if name.starts_with("__") && name.ends_with("_chk") {
        push_unique(evidence, format!("fortify:{name}"));
    }
}

fn push_unique(evidence: &mut Vec<String>, item: String) {
    if !evidence.contains(&item) {
        evidence.push(item);
    }
}

fn symbol_check(symbol_count: usize, evidence: Vec<String>) -> CheckResult {
    let has_protector = evidence.iter().any(|e| e.starts_with("stack-protector:"));
    let status = if has_protector {
        CheckStatus::Pass
    } else if symbol_count == 0 {
        CheckStatus::Unknown
    } else {
        CheckStatus::Fail
    };
    let detail = match status {
        CheckStatus::Pass => "stack-protector symbol evidence found",
        CheckStatus::Unknown => "no symbols available; hardening evidence not confirmable",
        CheckStatus::Fail => "no stack-protector symbol evidence",
    };
    CheckResult {
        id: CheckId::Symbols,
        status,
        required: false,
        detail: detail.to_string(),
        evidence,
    }
}

fn check(id: CheckId, status: CheckStatus, detail: &str) -> CheckResult {
    CheckResult {
        id,
        status,
        required: false,
        detail: detail.to_string(),
        evidence: Vec::new(),
    }
}

fn build_report(
    rel_path: &str,
    kind: TargetKind,
    size: u64,
    sha256: String,
    mut checks: Vec<CheckResult>,
) -> TargetReport {
    let required = kind.required_checks();
    for result in &mut checks {
        result.required = required.contains(&result.id);
    }
    TargetReport {
        path: rel_path.to_string(),
        kind,
        size,
        sha256,
        checks,
    }
}
