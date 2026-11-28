use std::collections::BTreeMap;

use object::read::{Object, ObjectSection};

use crate::inventory::hex_sha256;

/// Sections whose bytes are expected to vary between otherwise identical
/// reproducible builds (content-derived identifiers, embedded paths).
pub const VOLATILE_SECTIONS: &[&str] = &[".note.gnu.build-id"];

/// Sections that identify the toolchain producer.
pub const PRODUCER_SECTIONS: &[&str] = &[".comment"];

#[derive(Debug, Clone)]
pub struct ElfSummary {
    pub section_hashes: BTreeMap<String, String>,
    pub producer: Option<String>,
}

pub fn summarize(bytes: &[u8]) -> Option<ElfSummary> {
    let file = object::read::File::parse(bytes).ok()?;
    let mut section_hashes = BTreeMap::new();
    let mut producer = None;
    for section in file.sections() {
        let Ok(name) = section.name() else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        let Ok(data) = section.data() else {
            continue;
        };
        section_hashes.insert(name.to_string(), hex_sha256(data));
        if PRODUCER_SECTIONS.contains(&name) {
            let text: String = data
                .split(|b| *b == 0)
                .filter_map(|chunk| std::str::from_utf8(chunk).ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" | ");
            if !text.is_empty() {
                producer = Some(text);
            }
        }
    }
    Some(ElfSummary {
        section_hashes,
        producer,
    })
}

/// Names of sections whose hashes differ between the two summaries.
/// String tables that only mirror other sections' contents are ignored.
pub fn differing_sections(a: &ElfSummary, b: &ElfSummary) -> Vec<String> {
    let mut names: Vec<&String> = a
        .section_hashes
        .keys()
        .chain(b.section_hashes.keys())
        .collect();
    names.sort();
    names.dedup();
    names
        .into_iter()
        .filter(|name| {
            !name.starts_with(".shstrtab")
                && a.section_hashes.get(*name) != b.section_hashes.get(*name)
        })
        .cloned()
        .collect()
}
