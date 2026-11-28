//! 只读夹具加载器。
//!
//! 只读取给定目录内的仓库夹具文件，不访问网络、数据库或目录之外的路径。

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;

use crate::error::{ImpactError, ImpactResult};
use crate::model::{
    Artifact, DependencyEdge, DownloadedCredential, FixtureStore, MirrorReplica, Release,
    TestEnvironment,
};

const FIXTURE_FILES: [&str; 6] = [
    "releases.json",
    "artifacts.json",
    "dependencies.json",
    "mirror_replicas.json",
    "test_environments.json",
    "credentials.json",
];

/// 从仓库内夹具目录加载完整数据，并执行结构与外键校验。
pub fn load_fixture_store(fixture_dir: &Path) -> ImpactResult<FixtureStore> {
    if !fixture_dir.exists() || !fixture_dir.is_dir() {
        return Err(ImpactError::FixtureDirMissing(format!(
            "夹具目录不存在或不是目录: {}",
            fixture_dir.display()
        )));
    }

    let platform = fixture_dir
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "unknown".to_string());

    for file_name in FIXTURE_FILES {
        let path = fixture_dir.join(file_name);
        if !path.is_file() {
            return Err(ImpactError::FixtureFileMissing(format!(
                "缺少必需夹具文件: {}",
                path.display()
            )));
        }
    }

    let releases: Vec<Release> = read_json(fixture_dir, "releases.json")?;
    let artifacts: Vec<Artifact> = read_json(fixture_dir, "artifacts.json")?;
    let dependencies: Vec<DependencyEdge> = read_json(fixture_dir, "dependencies.json")?;
    let mirror_replicas: Vec<MirrorReplica> = read_json(fixture_dir, "mirror_replicas.json")?;
    let test_environments: Vec<TestEnvironment> = read_json(fixture_dir, "test_environments.json")?;
    let credentials: Vec<DownloadedCredential> = read_json(fixture_dir, "credentials.json")?;

    let store = FixtureStore {
        platform,
        releases,
        artifacts,
        dependencies,
        mirror_replicas,
        test_environments,
        credentials,
    };
    validate_store(fixture_dir, &store)?;
    Ok(store)
}

fn read_json<T: DeserializeOwned>(fixture_dir: &Path, file_name: &str) -> ImpactResult<T> {
    let path = fixture_dir.join(file_name);
    if !path.is_file() {
        return Err(ImpactError::FixtureFileMissing(format!(
            "缺少必需夹具文件: {}",
            path.display()
        )));
    }
    let content = fs::read_to_string(&path).map_err(|err| {
        ImpactError::FixtureInvalid(format!("读取 {} 失败: {err}", path.display()))
    })?;
    serde_json::from_str(&content)
        .map_err(|err| ImpactError::FixtureInvalid(format!("解析 {} 失败: {err}", path.display())))
}

/// 跨文件引用完整性校验，保证影响图计算不会建立在断链数据上。
fn validate_store(fixture_dir: &Path, store: &FixtureStore) -> ImpactResult<()> {
    let release_keys: BTreeSet<String> = store
        .releases
        .iter()
        .map(|r| release_key(&r.product, &r.version))
        .collect();

    if release_keys.is_empty() {
        return Err(ImpactError::FixtureInvalid(
            "releases.json 至少需要一条发布记录".to_string(),
        ));
    }

    let mut artifact_ids: BTreeSet<&str> = BTreeSet::new();
    for artifact in &store.artifacts {
        if !artifact_ids.insert(artifact.artifact_id.as_str()) {
            return Err(ImpactError::FixtureInvalid(format!(
                "artifact_id 重复: {}",
                artifact.artifact_id
            )));
        }
        require_release(store, &artifact.product, &artifact.version)?;
        let blob = safe_join(fixture_dir, &artifact.blob_path)?;
        if !blob.is_file() {
            return Err(ImpactError::ArtifactBlobMissing(format!(
                "制品 {} 的 blob 不存在: {}",
                artifact.artifact_id,
                blob.display()
            )));
        }
    }

    for edge in &store.dependencies {
        require_release(store, &edge.dependent_product, &edge.dependent_version)?;
        require_release(store, &edge.depends_on_product, &edge.depends_on_version)?;
    }

    for replica in &store.mirror_replicas {
        require_release(store, &replica.product, &replica.version)?;
    }
    for env in &store.test_environments {
        require_release(store, &env.product, &env.version)?;
    }
    for cred in &store.credentials {
        require_release(store, &cred.product, &cred.version)?;
    }

    Ok(())
}

fn require_release(store: &FixtureStore, product: &str, version: &str) -> ImpactResult<()> {
    let exists = store
        .releases
        .iter()
        .any(|r| r.product == product && r.version == version);
    if exists {
        Ok(())
    } else {
        Err(ImpactError::ReferenceBroken(format!(
            "引用了不存在的发布 {product}@{version}"
        )))
    }
}

/// 阻止 `..` 之类的路径逃逸出夹具目录。
fn safe_join(base: &Path, relative: &str) -> ImpactResult<PathBuf> {
    let rel = Path::new(relative);
    if rel.is_absolute()
        || rel
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(ImpactError::FixtureInvalid(format!(
            "blob_path 必须是夹具目录内的相对路径: {relative}"
        )));
    }
    Ok(base.join(rel))
}

pub(crate) fn release_key(product: &str, version: &str) -> String {
    format!("{product}@{version}")
}
