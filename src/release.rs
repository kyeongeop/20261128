//! Release descriptor loading for fixture-driven verification.

use std::fs;
use std::path::{Component, Path, PathBuf};

use serde_json::{Map, Value};

use crate::error::{ProvenanceError, ProvenanceResult, RELEASE_MALFORMED, RELEASE_PARSE};
use crate::model::{MaterialInput, ReleaseSpec};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseSource {
    pub spec: ReleaseSpec,
    pub descriptor_path: PathBuf,
}

pub fn load_release(path: &Path) -> ProvenanceResult<ReleaseSource> {
    let bytes = fs::read(path).map_err(|err| {
        ProvenanceError::io(
            RELEASE_PARSE,
            &format!("cannot read release descriptor `{}`", path.display()),
            err,
        )
    })?;
    let value: Value = serde_json::from_slice(&bytes).map_err(|err| {
        ProvenanceError::new(
            RELEASE_PARSE,
            format!("invalid release descriptor JSON: {err}"),
        )
    })?;
    let root = value.as_object().ok_or_else(|| {
        ProvenanceError::new(RELEASE_MALFORMED, "release descriptor must be an object")
    })?;
    let base = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let spec = parse_spec(root, base)?;
    Ok(ReleaseSource {
        spec,
        descriptor_path: path.to_path_buf(),
    })
}

fn parse_spec(root: &Map<String, Value>, base: &Path) -> ProvenanceResult<ReleaseSpec> {
    let (package, version) = package_identity(root)?;
    let builder = builder_identity(root)?;
    let artifact = required_path(root, &["artifact", "artifact_path"], base, "artifact")?;
    let provenance = required_path(root, &["provenance", "provenance_path"], base, "provenance")?;
    let materials = parse_materials(root.get("materials"), base)?;
    Ok(ReleaseSpec {
        package,
        version,
        builder,
        artifact,
        provenance,
        materials,
    })
}

fn package_identity(root: &Map<String, Value>) -> ProvenanceResult<(String, String)> {
    if let Some(package) = root.get("package").and_then(Value::as_object) {
        let name = string_in(package, &["name"]).ok_or_else(|| {
            ProvenanceError::new(RELEASE_MALFORMED, "package.name must be a non-empty string")
        })?;
        let version = string_in(package, &["version"]).ok_or_else(|| {
            ProvenanceError::new(
                RELEASE_MALFORMED,
                "package.version must be a non-empty string",
            )
        })?;
        return Ok((name, version));
    }
    let name = string_in(root, &["package", "package_name", "name"]).ok_or_else(|| {
        ProvenanceError::new(RELEASE_MALFORMED, "package must be a name or object")
    })?;
    let version = string_in(root, &["version"]).ok_or_else(|| {
        ProvenanceError::new(RELEASE_MALFORMED, "version must be a non-empty string")
    })?;
    Ok((name, version))
}

fn builder_identity(root: &Map<String, Value>) -> ProvenanceResult<String> {
    if let Some(builder) = root.get("builder") {
        if let Some(text) = builder
            .as_str()
            .map(str::trim)
            .filter(|text| !text.is_empty())
        {
            return Ok(text.to_owned());
        }
        if let Some(object) = builder.as_object()
            && let Some(id) = string_in(object, &["id", "builder_id", "builderId"])
        {
            return Ok(id);
        }
    }
    string_in(
        root,
        &[
            "builder_id",
            "builderId",
            "expected_builder",
            "expectedBuilder",
            "trusted_builder",
        ],
    )
    .ok_or_else(|| {
        ProvenanceError::new(
            RELEASE_MALFORMED,
            "builder must name the expected trusted builder",
        )
    })
}

fn required_path(
    root: &Map<String, Value>,
    keys: &[&str],
    base: &Path,
    field: &str,
) -> ProvenanceResult<PathBuf> {
    for key in keys {
        if let Some(value) = root.get(*key) {
            let text = match value {
                Value::String(text) if !text.trim().is_empty() => text.trim().to_owned(),
                Value::Object(object) => string_in(object, &["path", "file"]).ok_or_else(|| {
                    ProvenanceError::new(
                        RELEASE_MALFORMED,
                        format!("{field} object must contain a path"),
                    )
                })?,
                _ => {
                    return Err(ProvenanceError::new(
                        RELEASE_MALFORMED,
                        format!("{field} must be a non-empty path string"),
                    ));
                }
            };
            return Ok(resolve_path(base, Path::new(&text)));
        }
    }
    Err(ProvenanceError::new(
        RELEASE_MALFORMED,
        format!("{field} path is required"),
    ))
}

fn parse_materials(value: Option<&Value>, base: &Path) -> ProvenanceResult<Vec<MaterialInput>> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    match value {
        Value::Array(items) => items
            .iter()
            .map(|item| parse_material_entry(item, None, base))
            .collect(),
        Value::Object(object) => {
            let mut keys: Vec<&String> = object.keys().collect();
            keys.sort();
            keys.into_iter()
                .map(|uri| parse_material_entry(&object[uri], Some(uri), base))
                .collect()
        }
        _ => Err(ProvenanceError::new(
            RELEASE_MALFORMED,
            "materials must be an array or object",
        )),
    }
}

fn parse_material_entry(
    value: &Value,
    fallback_uri: Option<&str>,
    base: &Path,
) -> ProvenanceResult<MaterialInput> {
    match value {
        Value::String(path) if !path.trim().is_empty() => {
            let uri = fallback_uri.unwrap_or(path.trim());
            Ok(MaterialInput {
                uri: uri.to_owned(),
                path: resolve_path(base, Path::new(path.trim())),
            })
        }
        Value::Object(object) => {
            let path = string_in(object, &["path", "file"]).ok_or_else(|| {
                ProvenanceError::new(RELEASE_MALFORMED, "material entry must contain a path")
            })?;
            let uri = string_in(object, &["uri", "source"])
                .or_else(|| fallback_uri.map(str::to_owned))
                .unwrap_or_else(|| path.clone());
            Ok(MaterialInput {
                uri,
                path: resolve_path(base, Path::new(&path)),
            })
        }
        _ => Err(ProvenanceError::new(
            RELEASE_MALFORMED,
            "material entries must be path strings or objects",
        )),
    }
}

fn resolve_path(base: &Path, path: &Path) -> PathBuf {
    let candidate = if path.is_absolute() {
        path.to_path_buf()
    } else {
        let joined = base.join(path);
        if joined.exists() {
            joined
        } else {
            path.to_path_buf()
        }
    };
    normalize_path(&candidate)
}

fn normalize_path(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    normalized.push("..");
                }
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

fn string_in(object: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|key| {
        object
            .get(*key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .map(str::to_owned)
    })
}
