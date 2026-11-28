use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::elfmeta::{self, ElfMeta};
use crate::error::Result;

/// Where a search directory came from, in loader priority order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum SearchSource {
    /// DT_RPATH of the object that declares the dependency.
    #[serde(rename = "rpath")]
    Rpath,
    /// DT_RPATH inherited from an ancestor in the load chain.
    #[serde(rename = "rpath_ancestor")]
    RpathAncestor(String),
    /// DT_RUNPATH of the object that declares the dependency.
    #[serde(rename = "runpath")]
    Runpath,
    /// Platform default directories (/lib, /usr/lib, ...).
    #[serde(rename = "system_default")]
    SystemDefault,
}

/// One directory the dynamic loader will search, in priority order.
#[derive(Debug, Clone, Serialize)]
pub struct SearchDir {
    pub priority: usize,
    /// Raw entry as stored in DT_RPATH / DT_RUNPATH ("" for empty entries).
    pub raw: String,
    /// Absolute directory after $ORIGIN expansion; `None` for empty entries
    /// (the loader falls back to the process working directory).
    pub resolved: Option<String>,
    /// Directory of the artifact that owns this entry ($ORIGIN anchor).
    pub origin_dir: Option<String>,
    pub source: SearchSource,
}

/// One resolved (or unresolved) dependency edge in the load chain.
#[derive(Debug, Clone, Serialize)]
pub struct DepNode {
    pub name: String,
    pub resolved_path: Option<String>,
    pub search_dirs: Vec<SearchDir>,
    pub children: Vec<DepNode>,
}

pub const SYSTEM_DEFAULT_DIRS: [&str; 4] = ["/lib", "/usr/lib", "/lib64", "/usr/lib64"];

/// Index of every ELF artifact discovered under the scanned root.
pub struct ArtifactIndex {
    pub artifacts: Vec<ElfMeta>,
    by_name: BTreeMap<String, usize>,
}

impl ArtifactIndex {
    /// Recursively scan `root` for ELF files. Only reads inside `root`.
    pub fn scan(root: &Path) -> Result<Self> {
        let mut artifacts = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let entries = match std::fs::read_dir(&dir) {
                Ok(entries) => entries,
                Err(_) => continue,
            };
            for entry in entries.flatten() {
                let path = entry.path();
                let file_type = match entry.file_type() {
                    Ok(ft) => ft,
                    Err(_) => continue,
                };
                if file_type.is_dir() {
                    stack.push(path);
                } else if file_type.is_file() {
                    if let Ok(meta) = elfmeta::inspect(&path) {
                        artifacts.push(meta);
                    }
                }
            }
        }
        artifacts.sort_by(|a, b| a.path.cmp(&b.path));
        let mut by_name = BTreeMap::new();
        for (idx, meta) in artifacts.iter().enumerate() {
            if let Some(soname) = &meta.soname {
                by_name.entry(soname.clone()).or_insert(idx);
            }
            if let Some(file_name) = meta.path.file_name().and_then(|n| n.to_str()) {
                by_name.entry(file_name.to_string()).or_insert(idx);
            }
        }
        Ok(ArtifactIndex { artifacts, by_name })
    }

    pub fn lookup(&self, name: &str) -> Option<&ElfMeta> {
        self.by_name.get(name).map(|idx| &self.artifacts[*idx])
    }
}

/// Expand `$ORIGIN` / `${ORIGIN}` against the directory of `owner`.
pub fn expand_origin(entry: &str, owner_dir: &Path) -> String {
    let origin = owner_dir.to_string_lossy();
    entry
        .replace("${ORIGIN}", &origin)
        .replace("$ORIGIN", &origin)
}

fn owner_dir(meta: &ElfMeta) -> PathBuf {
    meta.path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn push_entries(
    out: &mut Vec<SearchDir>,
    entries: &[String],
    origin_dir: &Path,
    source: &SearchSource,
) {
    for raw in entries {
        let resolved = if raw.is_empty() {
            None
        } else {
            Some(expand_origin(raw, origin_dir))
        };
        out.push(SearchDir {
            priority: 0,
            raw: raw.clone(),
            resolved,
            origin_dir: Some(origin_dir.to_string_lossy().into_owned()),
            source: source.clone(),
        });
    }
}

/// Compute the ordered search directories for a dependency declared by
/// `dependent`, given the chain of ancestors that loaded it (root first).
///
/// Mirrors ld.so semantics: DT_RPATH applies transitively from the
/// dependent outward to the chain root, but only for objects without
/// DT_RUNPATH; DT_RUNPATH applies only to the dependent itself.
pub fn search_dirs_for(dependent: &ElfMeta, ancestors: &[&ElfMeta]) -> Vec<SearchDir> {
    let mut out = Vec::new();
    if dependent.runpath.is_empty() {
        let origin = owner_dir(dependent);
        push_entries(&mut out, &dependent.rpath, &origin, &SearchSource::Rpath);
    }
    for ancestor in ancestors.iter().rev() {
        if ancestor.runpath.is_empty() && !ancestor.rpath.is_empty() {
            let origin = owner_dir(ancestor);
            let label = ancestor
                .path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            push_entries(
                &mut out,
                &ancestor.rpath,
                &origin,
                &SearchSource::RpathAncestor(label),
            );
        }
    }
    if !dependent.runpath.is_empty() {
        let origin = owner_dir(dependent);
        push_entries(
            &mut out,
            &dependent.runpath,
            &origin,
            &SearchSource::Runpath,
        );
    }
    for dir in SYSTEM_DEFAULT_DIRS {
        out.push(SearchDir {
            priority: 0,
            raw: dir.to_string(),
            resolved: Some(dir.to_string()),
            origin_dir: None,
            source: SearchSource::SystemDefault,
        });
    }
    for (idx, dir) in out.iter_mut().enumerate() {
        dir.priority = idx + 1;
    }
    out
}

/// Build the dependency chain for `meta`, resolving names against `index`.
pub fn build_chain(index: &ArtifactIndex, meta: &ElfMeta) -> Vec<DepNode> {
    let mut visiting = HashSet::new();
    visiting.insert(meta.path.clone());
    let ancestors: Vec<&ElfMeta> = Vec::new();
    build_children(index, meta, &ancestors, &mut visiting)
}

fn build_children<'a>(
    index: &'a ArtifactIndex,
    meta: &'a ElfMeta,
    ancestors: &[&'a ElfMeta],
    visiting: &mut HashSet<PathBuf>,
) -> Vec<DepNode> {
    let search_dirs = search_dirs_for(meta, ancestors);
    let mut nodes = Vec::new();
    for needed in &meta.needed {
        let resolved = index.lookup(needed);
        let mut children = Vec::new();
        if let Some(child) = resolved {
            if visiting.insert(child.path.clone()) {
                let mut chain: Vec<&ElfMeta> = ancestors.to_vec();
                chain.push(meta);
                children = build_children(index, child, &chain, visiting);
                visiting.remove(&child.path);
            }
        }
        nodes.push(DepNode {
            name: needed.clone(),
            resolved_path: resolved.map(|m| m.path.to_string_lossy().into_owned()),
            search_dirs: search_dirs.clone(),
            children,
        });
    }
    nodes
}
