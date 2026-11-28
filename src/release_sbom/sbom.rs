//! Compact, deterministic CycloneDX 1.5 document generation.

use serde_json::{Map, Value, json};

use crate::artifact::ArtifactSummary;
use crate::model::{BuildConfig, Package, ProjectInfo, ReleaseRequest};

pub const SPEC_VERSION: &str = "1.5";
pub const TOOL_NAME: &str = "release-sbom";
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");

fn object() -> Map<String, Value> {
    Map::new()
}

fn purl_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'-' | b'_' | b'~' | b'/' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

pub fn project_ref(project: &ProjectInfo) -> String {
    format!(
        "project:{}@{}",
        purl_encode(&project.name),
        purl_encode(&project.version)
    )
}

pub fn package_ref(package: &Package) -> String {
    let base = format!(
        "pkg:{}/{}@{}",
        purl_encode(&package.package_manager),
        purl_encode(&package.name),
        purl_encode(&package.version)
    );
    if package.vendored {
        format!("{base}?vendored=true")
    } else {
        base
    }
}

fn property(name: &str, value: &str) -> Value {
    let mut map = object();
    map.insert("name".to_owned(), Value::String(name.to_owned()));
    map.insert("value".to_owned(), Value::String(value.to_owned()));
    Value::Object(map)
}

fn project_component(project: &ProjectInfo) -> Value {
    let mut map = object();
    map.insert("type".to_owned(), json!("application"));
    map.insert("bom-ref".to_owned(), json!(project_ref(project)));
    map.insert("name".to_owned(), json!(project.name));
    map.insert("version".to_owned(), json!(project.version));
    Value::Object(map)
}

fn tool_component() -> Value {
    let mut map = object();
    map.insert("type".to_owned(), json!("application"));
    map.insert(
        "bom-ref".to_owned(),
        json!(format!("tool:{TOOL_NAME}@{TOOL_VERSION}")),
    );
    map.insert("name".to_owned(), json!(TOOL_NAME));
    map.insert("version".to_owned(), json!(TOOL_VERSION));
    Value::Object(map)
}

fn build_properties(build: &BuildConfig) -> Vec<Value> {
    let mut props = vec![
        property("release:build.profile", &build.profile),
        property("release:build.target", &build.target),
        property("release:build.rustc", &build.rustc),
    ];
    if !build.features.is_empty() {
        props.push(property(
            "release:build.features",
            &build.features.join(","),
        ));
    }
    if !build.flags.is_empty() {
        props.push(property("release:build.flags", &build.flags.join(" ")));
    }
    if let Some(revision) = &build.source_revision {
        props.push(property("release:build.source_revision", revision));
    }
    if let Some(builder) = &build.builder {
        props.push(property("release:build.builder", builder));
    }
    props
}

fn package_component(package: &Package) -> Value {
    let mut map = object();
    let ref_name = package_ref(package);
    map.insert("type".to_owned(), json!("library"));
    map.insert("bom-ref".to_owned(), json!(&ref_name));
    map.insert("name".to_owned(), json!(package.name));
    map.insert("version".to_owned(), json!(package.version));
    map.insert("purl".to_owned(), json!(&ref_name));
    map.insert(
        "properties".to_owned(),
        json!([
            property("release:package_manager", &package.package_manager),
            property(
                "release:vendored",
                if package.vendored { "true" } else { "false" }
            )
        ]),
    );
    Value::Object(map)
}

fn artifact_component(artifact: &ArtifactSummary) -> Value {
    let mut map = object();
    map.insert("type".to_owned(), json!("file"));
    map.insert("bom-ref".to_owned(), json!(&artifact.bom_ref));
    map.insert("name".to_owned(), json!(&artifact.file_name));
    map.insert(
        "hashes".to_owned(),
        json!([
            {
                "alg": "SHA-256",
                "content": artifact.sha256,
            }
        ]),
    );
    map.insert(
        "properties".to_owned(),
        json!([
            property("release:artifact.path", &artifact.relative_path),
            property("release:artifact.format", &artifact.format),
            property("release:artifact.architecture", &artifact.architecture),
            property("release:artifact.size_bytes", &artifact.size.to_string()),
        ]),
    );
    Value::Object(map)
}

pub fn build_document(request: &ReleaseRequest, artifacts: &[ArtifactSummary]) -> Value {
    let mut metadata = object();
    metadata.insert("component".to_owned(), project_component(&request.project));
    let mut tools = object();
    tools.insert("components".to_owned(), json!([tool_component()]));
    metadata.insert("tools".to_owned(), Value::Object(tools));
    metadata.insert(
        "properties".to_owned(),
        Value::Array(build_properties(&request.build)),
    );

    let mut components: Vec<Value> = request.packages.iter().map(package_component).collect();
    components.extend(artifacts.iter().map(artifact_component));
    components.sort_by(|left, right| {
        left.get("bom-ref")
            .and_then(Value::as_str)
            .cmp(&right.get("bom-ref").and_then(Value::as_str))
    });

    let dependency_refs: Vec<Value> = request
        .packages
        .iter()
        .map(package_ref)
        .map(Value::String)
        .collect();
    let mut dependency = object();
    dependency.insert("ref".to_owned(), json!(project_ref(&request.project)));
    dependency.insert("dependsOn".to_owned(), Value::Array(dependency_refs));

    let mut document = object();
    document.insert("bomFormat".to_owned(), json!("CycloneDX"));
    document.insert("specVersion".to_owned(), json!(SPEC_VERSION));
    document.insert("version".to_owned(), json!(1));
    document.insert("metadata".to_owned(), Value::Object(metadata));
    document.insert("components".to_owned(), Value::Array(components));
    document.insert(
        "dependencies".to_owned(),
        json!([Value::Object(dependency)]),
    );
    Value::Object(document)
}

pub fn to_canonical_json(document: &Value) -> Vec<u8> {
    let mut buffer =
        serde_json::to_vec_pretty(document).expect("document serialization cannot fail");
    buffer.push(b'\n');
    buffer
}
