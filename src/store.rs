//! 制品仓库：目录布局、隔离、冻结、恢复双人确认。
//!
//! 目录布局：
//! ```text
//! <root>/
//!   catalog.json                     下载入口视图（渠道 -> 条目）
//!   packages/<artifact>/<version>/   原始制品
//!   quarantine/
//!     <versionId>/
//!       quarantine.json              隔离证据（不可变；恢复后追加 recovered 标记）
//!       package/                     原始包原样保留
//!   recovery/
//!     requests/<requestId>.json      恢复申请（不可变）
//!     decisions/<requestId>.json     第二人结论（不可变，每个申请至多一份）
//! ```

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::error::{Error, Result};
use crate::inspect::{inspect_object, sha256_file, ObjectInfo};
use crate::model::{Catalog, QuarantineRecord};

/// 制品仓库句柄，所有操作都限定在给定根目录内。
#[derive(Debug, Clone)]
pub struct ArtifactStore {
    pub(crate) root: PathBuf,
}

/// 隔离操作的输入。
#[derive(Debug, Clone)]
pub struct QuarantineInput {
    pub artifact: String,
    pub version: String,
    pub reason: String,
    pub operator: String,
}

/// 恢复申请的输入。
#[derive(Debug, Clone)]
pub struct RecoveryRequestInput {
    pub version_id: String,
    pub target_channel: String,
    pub requester: String,
    pub reason: String,
}

/// 第二人确认的输入。
#[derive(Debug, Clone)]
pub struct RecoveryDecisionInput {
    pub request_id: String,
    pub confirmer: String,
    pub approved: bool,
    pub note: String,
}

pub(crate) fn validate_identity(identity: &str) -> Result<()> {
    if identity.is_empty() || identity.chars().any(char::is_whitespace) {
        return Err(Error::invalid_identity(identity));
    }
    Ok(())
}

/// 仅允许路径片段为简单名称，杜绝越界路径。
pub(crate) fn validate_simple_name(name: &str, label: &str) -> Result<()> {
    if name.is_empty()
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || name.contains('\0')
    {
        return Err(Error::new("E1903", format!("非法{label}名称: {name:?}")));
    }
    Ok(())
}

pub(crate) fn utc_now() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{secs}")
}

/// 单调纳秒值，仅用于生成进程内唯一标识，不承载语义。
pub(crate) fn unique_nanos() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

pub(crate) fn write_json_atomic(path: &Path, value: &Value) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("json.tmp");
    let pretty = serde_json::to_vec_pretty(value)?;
    fs::write(&tmp, pretty)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

fn read_json(path: &Path) -> Result<Value> {
    let bytes = fs::read(path)?;
    Ok(serde_json::from_slice(&bytes)?)
}

impl ArtifactStore {
    /// 打开已存在的仓库；根目录必须包含 catalog.json。
    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        let root = root.as_ref().to_path_buf();
        if !root.join("catalog.json").is_file() {
            return Err(Error::store_not_initialized(&root));
        }
        Ok(ArtifactStore { root })
    }

    /// 在空目录上初始化仓库，建立 catalog 与各子目录。
    pub fn initialize(root: impl AsRef<Path>, channels: &[String]) -> Result<Self> {
        let root = root.as_ref().to_path_buf();
        fs::create_dir_all(root.join("packages"))?;
        fs::create_dir_all(root.join("quarantine"))?;
        fs::create_dir_all(root.join("recovery/requests"))?;
        fs::create_dir_all(root.join("recovery/decisions"))?;
        let catalog = Catalog::new(channels);
        write_json_atomic(&root.join("catalog.json"), &catalog.to_value())?;
        Ok(ArtifactStore { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn catalog_path(&self) -> PathBuf {
        self.root.join("catalog.json")
    }

    pub(crate) fn load_catalog(&self) -> Result<Catalog> {
        Catalog::from_value(read_json(&self.catalog_path())?)
    }

    pub(crate) fn save_catalog(&self, catalog: &Catalog) -> Result<()> {
        write_json_atomic(&self.catalog_path(), &catalog.to_value())
    }

    fn version_id(artifact: &str, version: &str) -> String {
        format!("{artifact}@{version}")
    }

    fn package_dir(&self, artifact: &str, version: &str) -> PathBuf {
        self.root.join("packages").join(artifact).join(version)
    }

    pub(crate) fn quarantine_dir(&self, version_id: &str) -> PathBuf {
        self.root.join("quarantine").join(version_id)
    }

    pub(crate) fn quarantine_record_path(&self, version_id: &str) -> PathBuf {
        self.quarantine_dir(version_id).join("quarantine.json")
    }

    pub(crate) fn request_path(&self, request_id: &str) -> PathBuf {
        self.root
            .join("recovery/requests")
            .join(format!("{request_id}.json"))
    }

    pub(crate) fn decision_path(&self, request_id: &str) -> PathBuf {
        self.root
            .join("recovery/decisions")
            .join(format!("{request_id}.json"))
    }

    /// 列出 catalog 中已知的全部渠道。
    pub fn known_channels(&self) -> Result<Vec<String>> {
        Ok(self.load_catalog()?.channels.keys().cloned().collect())
    }

    /// 下载入口快照（catalog 的只读 JSON 视图）。
    pub fn catalog_snapshot(&self) -> Result<Value> {
        Ok(self.load_catalog()?.to_value())
    }

    /// 向渠道追加下载入口（常规发布/推广操作）。
    pub fn publish(
        &self,
        channel: &str,
        artifact: &str,
        version: &str,
        operator: &str,
    ) -> Result<Value> {
        validate_identity(operator)?;
        validate_simple_name(artifact, "制品")?;
        validate_simple_name(version, "版本")?;
        let version_id = Self::version_id(artifact, version);
        if self.active_quarantine(&version_id)?.is_some() {
            return Err(Error::promotion_frozen(&version_id));
        }
        let mut catalog = self.load_catalog()?;
        if !catalog.channels.contains_key(channel) {
            return Err(Error::unknown_channel(channel));
        }
        let entry = json!({
            "versionId": version_id,
            "artifact": artifact,
            "version": version,
            "packagePath": self
                .package_dir(artifact, version)
                .strip_prefix(&self.root)
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default(),
            "publishedBy": operator,
            "publishedAt": utc_now(),
        });
        catalog.add_entry(channel, entry.clone())?;
        self.save_catalog(&catalog)?;
        Ok(entry)
    }
}

impl ArtifactStore {
    /// 读取指定版本的隔离证据；不存在或未隔离返回 `Ok(None)`。
    pub fn find_quarantine(&self, version_id: &str) -> Result<Option<QuarantineRecord>> {
        let path = self.quarantine_record_path(version_id);
        if !path.is_file() {
            return Ok(None);
        }
        Ok(Some(QuarantineRecord::from_value(&read_json(&path)?)?))
    }

    /// 隔离仍处于生效状态（未完成恢复）时返回证据。
    pub(crate) fn active_quarantine(&self, version_id: &str) -> Result<Option<QuarantineRecord>> {
        Ok(self
            .find_quarantine(version_id)?
            .filter(|record| record.recovered.is_none()))
    }

    /// 列出全部隔离证据（含已恢复的，用于审计）。
    pub fn list_quarantine(&self) -> Result<Vec<QuarantineRecord>> {
        let dir = self.root.join("quarantine");
        let mut records = Vec::new();
        if !dir.is_dir() {
            return Ok(records);
        }
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let record_path = entry.path().join("quarantine.json");
            if record_path.is_file() {
                records.push(QuarantineRecord::from_value(&read_json(&record_path)?)?);
            }
        }
        records.sort_by(|a, b| a.version_id.cmp(&b.version_id));
        Ok(records)
    }

    /// 在包目录中找到唯一的制品文件。
    fn locate_package_file(&self, artifact: &str, version: &str) -> Result<PathBuf> {
        let dir = self.package_dir(artifact, version);
        if !dir.is_dir() {
            return Err(Error::artifact_not_found(&Self::version_id(
                artifact, version,
            )));
        }
        let mut files = Vec::new();
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            if entry.file_type()?.is_file() {
                files.push(entry.path());
            }
        }
        match files.len() {
            1 => Ok(files.remove(0)),
            0 => Err(Error::artifact_not_found(&Self::version_id(
                artifact, version,
            ))),
            _ => Err(Error::new(
                "E1904",
                format!(
                    "包目录存在多个制品文件，无法判定隔离对象: {}",
                    dir.display()
                ),
            )),
        }
    }

    /// 将指定版本移入隔离区：移出所有下载入口、冻结推广、保留原始包与证据。
    pub fn quarantine(&self, input: &QuarantineInput) -> Result<QuarantineRecord> {
        validate_identity(&input.operator)?;
        validate_simple_name(&input.artifact, "制品")?;
        validate_simple_name(&input.version, "版本")?;
        if input.reason.trim().is_empty() {
            return Err(Error::new("E1905", "隔离原因不能为空"));
        }
        let version_id = Self::version_id(&input.artifact, &input.version);
        if self.quarantine_record_path(&version_id).is_file() {
            return Err(Error::already_quarantined(&version_id));
        }

        let package_file = self.locate_package_file(&input.artifact, &input.version)?;
        let (sha256, size) = sha256_file(&package_file)?;
        let ObjectInfo {
            format,
            arch,
            build_id,
        } = inspect_object(&package_file)?;

        let mut catalog = self.load_catalog()?;
        let mut removed_from_channels = Vec::new();
        for (channel, entries) in &catalog.channels {
            let present = entries
                .as_array()
                .map(|array| {
                    array.iter().any(|entry| {
                        entry.get("versionId").and_then(Value::as_str) == Some(version_id.as_str())
                    })
                })
                .unwrap_or(false);
            if present {
                removed_from_channels.push(channel.clone());
            }
        }
        removed_from_channels.sort();
        catalog.remove_version(&version_id);

        let qdir = self.quarantine_dir(&version_id);
        let package_dest_dir = qdir.join("package");
        fs::create_dir_all(&package_dest_dir)?;
        let file_name = package_file
            .file_name()
            .ok_or_else(|| Error::new("E1904", "制品路径缺少文件名"))?;
        let dest = package_dest_dir.join(file_name);
        fs::rename(&package_file, &dest)?;

        let original_path = package_file
            .strip_prefix(&self.root)
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|_| package_file.to_string_lossy().to_string());
        let quarantined_path = dest
            .strip_prefix(&self.root)
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|_| dest.to_string_lossy().to_string());

        let record = QuarantineRecord {
            version_id: version_id.clone(),
            artifact: input.artifact.clone(),
            original_path,
            quarantined_path,
            sha256,
            size,
            object_format: format,
            object_arch: arch,
            build_id,
            reason: input.reason.clone(),
            operator: input.operator.clone(),
            quarantined_at: utc_now(),
            removed_from_channels,
            recovered: None,
        };
        write_json_atomic(
            &self.quarantine_record_path(&version_id),
            &record.to_value(),
        )?;
        self.save_catalog(&catalog)?;
        Ok(record)
    }
}
