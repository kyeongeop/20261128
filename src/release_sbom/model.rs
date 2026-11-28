//! Typed release request parsed from the platform JSON descriptor.

use std::path::PathBuf;

use serde_json::Value;

use crate::error::{
    BUILD_CONFIG_INVALID, PACKAGE_DUPLICATE, PACKAGE_INVALID, PROJECT_INVALID, REQUEST_MALFORMED,
    REQUEST_PARSE, SbomError, SbomResult,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectInfo {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    pub name: String,
    pub version: String,
    pub package_manager: String,
    pub vendored: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildConfig {
    pub profile: String,
    pub target: String,
    pub rustc: String,
    pub features: Vec<String>,
    pub flags: Vec<String>,
    pub source_revision: Option<String>,
    pub builder: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ArtifactRef {
    pub path: PathBuf,
}

#[derive(Debug, Clone)]
pub struct ReleaseRequest {
    pub project: ProjectInfo,
    pub packages: Vec<Package>,
    pub build: BuildConfig,
    pub artifacts: Vec<ArtifactRef>,
}

fn as_object<'a>(value: &'a Value, field: &str) -> SbomResult<&'a serde_json::Map<String, Value>> {
    value.get(field).and_then(Value::as_object).ok_or_else(|| {
        SbomError::new(
            REQUEST_MALFORMED,
            format!("field `{field}` must be an object"),
        )
    })
}

fn as_array<'a>(value: &'a Value, field: &str) -> SbomResult<&'a Vec<Value>> {
    value.get(field).and_then(Value::as_array).ok_or_else(|| {
        SbomError::new(
            REQUEST_MALFORMED,
            format!("field `{field}` must be an array"),
        )
    })
}

fn nonempty_string(
    obj: &serde_json::Map<String, Value>,
    field: &str,
    code: u32,
) -> SbomResult<String> {
    match obj.get(field).and_then(Value::as_str) {
        Some(text) if !text.trim().is_empty() => Ok(text.to_owned()),
        _ => Err(SbomError::new(
            code,
            format!("field `{field}` must be a non-empty string"),
        )),
    }
}

fn optional_string(
    obj: &serde_json::Map<String, Value>,
    field: &str,
    code: u32,
) -> SbomResult<Option<String>> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) if !text.trim().is_empty() => Ok(Some(text.clone())),
        Some(Value::String(_)) => Err(SbomError::new(
            code,
            format!("field `{field}` must not be an empty string"),
        )),
        Some(_) => Err(SbomError::new(
            code,
            format!("field `{field}` must be a string"),
        )),
    }
}

fn string_array(
    obj: &serde_json::Map<String, Value>,
    field: &str,
    code: u32,
) -> SbomResult<Vec<String>> {
    let mut out = Vec::new();
    match obj.get(field) {
        None | Some(Value::Null) => {}
        Some(Value::Array(items)) => {
            for item in items {
                match item.as_str() {
                    Some(text) if !text.trim().is_empty() => out.push(text.to_owned()),
                    _ => {
                        return Err(SbomError::new(
                            code,
                            format!("field `{field}` must contain only non-empty strings"),
                        ));
                    }
                }
            }
        }
        Some(_) => {
            return Err(SbomError::new(
                code,
                format!("field `{field}` must be an array of strings"),
            ));
        }
    }
    Ok(out)
}

fn parse_project(value: &Value) -> SbomResult<ProjectInfo> {
    let obj = as_object(value, "project")?;
    Ok(ProjectInfo {
        name: nonempty_string(obj, "name", PROJECT_INVALID)?,
        version: nonempty_string(obj, "version", PROJECT_INVALID)?,
    })
}

fn parse_packages(value: &Value) -> SbomResult<Vec<Package>> {
    let items = as_array(value, "packages")?;
    let mut packages = Vec::with_capacity(items.len());
    for item in items {
        let obj = item
            .as_object()
            .ok_or_else(|| SbomError::new(PACKAGE_INVALID, "every package must be an object"))?;
        let package = Package {
            name: nonempty_string(obj, "name", PACKAGE_INVALID)?,
            version: nonempty_string(obj, "version", PACKAGE_INVALID)?,
            package_manager: nonempty_string(obj, "package_manager", PACKAGE_INVALID)?,
            vendored: match obj.get("vendored") {
                Some(Value::Bool(flag)) => *flag,
                None | Some(Value::Null) => false,
                Some(_) => {
                    return Err(SbomError::new(
                        PACKAGE_INVALID,
                        "field `vendored` must be a boolean",
                    ));
                }
            },
        };
        if packages.iter().any(|existing: &Package| {
            existing.name == package.name
                && existing.version == package.version
                && existing.package_manager == package.package_manager
                && existing.vendored == package.vendored
        }) {
            return Err(SbomError::new(
                PACKAGE_DUPLICATE,
                format!(
                    "duplicate package entry `{} {}` (manager `{}`, vendored {})",
                    package.name, package.version, package.package_manager, package.vendored
                ),
            ));
        }
        packages.push(package);
    }
    Ok(packages)
}

fn parse_build(value: &Value) -> SbomResult<BuildConfig> {
    let obj = as_object(value, "build")?;
    Ok(BuildConfig {
        profile: nonempty_string(obj, "profile", BUILD_CONFIG_INVALID)?,
        target: nonempty_string(obj, "target", BUILD_CONFIG_INVALID)?,
        rustc: nonempty_string(obj, "rustc", BUILD_CONFIG_INVALID)?,
        features: string_array(obj, "features", BUILD_CONFIG_INVALID)?,
        flags: string_array(obj, "flags", BUILD_CONFIG_INVALID)?,
        source_revision: optional_string(obj, "source_revision", BUILD_CONFIG_INVALID)?,
        builder: optional_string(obj, "builder", BUILD_CONFIG_INVALID)?,
    })
}

fn parse_artifacts(value: &Value) -> SbomResult<Vec<ArtifactRef>> {
    let items = as_array(value, "artifacts")?;
    let mut artifacts = Vec::with_capacity(items.len());
    for item in items {
        match item.as_str() {
            Some(text) if !text.trim().is_empty() => artifacts.push(ArtifactRef {
                path: PathBuf::from(text),
            }),
            _ => {
                return Err(SbomError::new(
                    REQUEST_MALFORMED,
                    "field `artifacts` must contain only non-empty path strings",
                ));
            }
        }
    }
    Ok(artifacts)
}

impl ReleaseRequest {
    pub fn parse_json(bytes: &[u8]) -> SbomResult<Self> {
        let value: Value = serde_json::from_slice(bytes)
            .map_err(|err| SbomError::new(REQUEST_PARSE, format!("invalid JSON: {err}")))?;
        if !value.is_object() {
            return Err(SbomError::new(
                REQUEST_MALFORMED,
                "request body must be a JSON object",
            ));
        }
        Ok(ReleaseRequest {
            project: parse_project(&value)?,
            packages: parse_packages(&value)?,
            build: parse_build(&value)?,
            artifacts: parse_artifacts(&value)?,
        })
    }
}
