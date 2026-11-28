use std::collections::BTreeSet;

use serde::Serialize;

use crate::elfutil;
use crate::inventory::{FileEntry, FileKind, Inventory};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    /// File set or source-manifest divergence.
    Source,
    /// Attributable to differing compiler/linker versions.
    Toolchain,
    /// Confined to metadata known to vary between reproducible builds.
    VolatileMetadata,
    /// No explanation found; needs a human.
    Unexplained,
}

impl Category {
    pub fn as_str(self) -> &'static str {
        match self {
            Category::Source => "source",
            Category::Toolchain => "toolchain",
            Category::VolatileMetadata => "volatile_metadata",
            Category::Unexplained => "unexplained",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct FileDiff {
    pub path: String,
    pub category: Category,
    pub detail: String,
    pub left_size: Option<u64>,
    pub right_size: Option<u64>,
    pub left_sha256: Option<String>,
    pub right_sha256: Option<String>,
    /// Id of the active exception that covers this diff, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exception: Option<String>,
}

pub fn compare(left: &Inventory, right: &Inventory) -> Vec<FileDiff> {
    let mut diffs = Vec::new();
    let paths: BTreeSet<&String> = left.files.keys().chain(right.files.keys()).collect();
    for path in paths {
        match (left.files.get(path), right.files.get(path)) {
            (Some(a), None) => diffs.push(FileDiff {
                path: path.clone(),
                category: Category::Source,
                detail: "present only in left build".to_string(),
                left_size: Some(a.size),
                right_size: None,
                left_sha256: Some(a.sha256.clone()),
                right_sha256: None,
                exception: None,
            }),
            (None, Some(b)) => diffs.push(FileDiff {
                path: path.clone(),
                category: Category::Source,
                detail: "present only in right build".to_string(),
                left_size: None,
                right_size: Some(b.size),
                left_sha256: None,
                right_sha256: Some(b.sha256.clone()),
                exception: None,
            }),
            (Some(a), Some(b)) => {
                if let Some(diff) = classify_pair(a, b, left, right) {
                    diffs.push(diff);
                }
            }
            (None, None) => {}
        }
    }
    diffs
}

fn classify_elf_pair(
    a: &FileEntry,
    b: &FileEntry,
    left: &Inventory,
    right: &Inventory,
) -> (Category, String) {
    let la = std::fs::read(&a.abs_path).unwrap_or_default();
    let rb = std::fs::read(&b.abs_path).unwrap_or_default();
    let sa = elfutil::summarize(&la);
    let sb = elfutil::summarize(&rb);
    let (Some(sa), Some(sb)) = (sa, sb) else {
        return (
            Category::Unexplained,
            "ELF parse failed on at least one side".to_string(),
        );
    };
    let differing = elfutil::differing_sections(&sa, &sb);
    if differing
        .iter()
        .all(|s| elfutil::VOLATILE_SECTIONS.contains(&s.as_str()))
    {
        return (
            Category::VolatileMetadata,
            format!(
                "differences confined to volatile sections: {}",
                differing.join(", ")
            ),
        );
    }
    let producer_differs = sa.producer != sb.producer;
    let toolchain_sections_only = differing
        .iter()
        .all(|s| elfutil::PRODUCER_SECTIONS.contains(&s.as_str()));
    if toolchain_sections_only || producer_differs {
        return (
            Category::Toolchain,
            format!(
                "toolchain producer differs ({:?} vs {:?}); sections: {}",
                sa.producer,
                sb.producer,
                differing.join(", ")
            ),
        );
    }
    if left.manifest.toolchain != right.manifest.toolchain {
        return (
            Category::Toolchain,
            format!(
                "sections {} differ and manifests record different toolchains ({} {} vs {} {})",
                differing.join(", "),
                left.manifest.toolchain.name,
                left.manifest.toolchain.version,
                right.manifest.toolchain.name,
                right.manifest.toolchain.version,
            ),
        );
    }
    (
        Category::Unexplained,
        format!("ELF sections differ: {}", differing.join(", ")),
    )
}

fn classify_text_pair(
    a: &FileEntry,
    b: &FileEntry,
    left: &Inventory,
    right: &Inventory,
) -> (Category, String) {
    let la = std::fs::read_to_string(&a.abs_path).unwrap_or_default();
    let rb = std::fs::read_to_string(&b.abs_path).unwrap_or_default();
    let lines_a: Vec<&str> = la.lines().collect();
    let lines_b: Vec<&str> = rb.lines().collect();
    let mut changed: Vec<(String, String)> = Vec::new();
    for i in 0..lines_a.len().max(lines_b.len()) {
        let x = lines_a.get(i).copied().unwrap_or("");
        let y = lines_b.get(i).copied().unwrap_or("");
        if x != y {
            changed.push((x.to_string(), y.to_string()));
        }
    }
    if !changed.is_empty()
        && changed
            .iter()
            .all(|(x, y)| is_volatile_line(x) && is_volatile_line(y))
    {
        return (
            Category::VolatileMetadata,
            format!(
                "{} changed line(s) all match known volatile patterns (timestamps, build paths)",
                changed.len()
            ),
        );
    }
    if left.manifest.source_digest != right.manifest.source_digest {
        return (
            Category::Source,
            "text differs and manifests record different source digests".to_string(),
        );
    }
    (
        Category::Unexplained,
        format!("{} changed line(s) with no known explanation", changed.len()),
    )
}

fn is_volatile_line(line: &str) -> bool {
    let looks_like_timestamp = {
        let b = line.as_bytes();
        b.len() >= 20
            && line.contains('T')
            && line.matches('-').count() >= 2
            && line.matches(':').count() >= 2
    };
    let looks_like_build_path =
        line.contains("/tmp/") || line.contains("/build/") || line.contains("builder-");
    looks_like_timestamp || looks_like_build_path
}

fn classify_pair(
    a: &FileEntry,
    b: &FileEntry,
    left: &Inventory,
    right: &Inventory,
) -> Option<FileDiff> {
    if a.sha256 == b.sha256 {
        // mtimes are volatile by definition and are not tracked; permission
        // bits are the volatile metadata we do compare.
        if a.mode != b.mode {
            return Some(FileDiff {
                path: a.path.clone(),
                category: Category::VolatileMetadata,
                detail: format!(
                    "content identical; permission bits differ (mode {:o} vs {:o})",
                    a.mode, b.mode
                ),
                left_size: Some(a.size),
                right_size: Some(b.size),
                left_sha256: Some(a.sha256.clone()),
                right_sha256: Some(b.sha256.clone()),
                exception: None,
            });
        }
        return None;
    }

    let (category, detail) = match (a.kind, b.kind) {
        (FileKind::Elf, FileKind::Elf) => classify_elf_pair(a, b, left, right),
        (FileKind::Text, FileKind::Text) => classify_text_pair(a, b, left, right),
        _ => (
            Category::Unexplained,
            "binary contents differ; no structural explanation found".to_string(),
        ),
    };

    Some(FileDiff {
        path: a.path.clone(),
        category,
        detail,
        left_size: Some(a.size),
        right_size: Some(b.size),
        left_sha256: Some(a.sha256.clone()),
        right_sha256: Some(b.sha256.clone()),
        exception: None,
    })
}
