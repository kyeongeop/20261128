//! 持久化数据模型。所有落盘结构均通过 `serde_json::Value` 手工构造与解析，
//! 字段名即存储契约，不得随意改名。

use serde_json::{json, Map, Value};

use crate::error::{Error, Result};

/// catalog.json：下载入口视图与仓库元数据。
#[derive(Debug, Clone)]
pub struct Catalog {
    pub schema_version: u32,
    /// 渠道 -> 该渠道下的下载条目（按数组顺序展示）。
    pub channels: Map<String, Value>,
}

pub const CATALOG_SCHEMA_VERSION: u32 = 1;

impl Catalog {
    pub fn new(known_channels: &[String]) -> Self {
        let mut channels = Map::new();
        for channel in known_channels {
            channels.insert(channel.clone(), json!([]));
        }
        Catalog {
            schema_version: CATALOG_SCHEMA_VERSION,
            channels,
        }
    }

    pub fn to_value(&self) -> Value {
        json!({
            "schemaVersion": self.schema_version,
            "channels": self.channels,
        })
    }

    pub fn from_value(value: Value) -> Result<Self> {
        let obj = value
            .as_object()
            .ok_or_else(|| Error::new("E1901", "catalog 根节点必须是 JSON 对象"))?;
        let schema_version = obj
            .get("schemaVersion")
            .and_then(Value::as_u64)
            .ok_or_else(|| Error::new("E1901", "catalog 缺少 schemaVersion"))?
            as u32;
        let channels = obj
            .get("channels")
            .and_then(Value::as_object)
            .ok_or_else(|| Error::new("E1901", "catalog 缺少 channels 对象"))?
            .clone();
        for entries in channels.values() {
            if !entries.is_array() {
                return Err(Error::new("E1901", "catalog 中每个渠道的条目必须是数组"));
            }
        }
        Ok(Catalog {
            schema_version,
            channels,
        })
    }

    /// 在指定渠道追加下载入口。
    pub fn add_entry(&mut self, channel: &str, entry: Value) -> Result<()> {
        let entries = self
            .channels
            .get_mut(channel)
            .ok_or_else(|| Error::unknown_channel(channel))?
            .as_array_mut()
            .expect("catalog 渠道条目在加载时已校验为数组");
        entries.push(entry);
        Ok(())
    }

    /// 移除指定渠道中匹配版本的下载入口，返回实际移除的条目数量。
    pub fn remove_version(&mut self, version_id: &str) -> usize {
        let mut removed = 0;
        for entries in self.channels.values_mut() {
            let array = entries
                .as_array_mut()
                .expect("catalog 渠道条目在加载时已校验为数组");
            let before = array.len();
            array
                .retain(|entry| entry.get("versionId").and_then(Value::as_str) != Some(version_id));
            removed += before - array.len();
        }
        removed
    }

    pub fn channel_has_version(&self, channel: &str, version_id: &str) -> bool {
        self.channels
            .get(channel)
            .and_then(Value::as_array)
            .map(|entries| {
                entries
                    .iter()
                    .any(|entry| entry.get("versionId").and_then(Value::as_str) == Some(version_id))
            })
            .unwrap_or(false)
    }
}

/// 隔离证据（quarantine.json）。记录后不可变。
#[derive(Debug, Clone)]
pub struct QuarantineRecord {
    pub version_id: String,
    pub artifact: String,
    pub original_path: String,
    pub quarantined_path: String,
    pub sha256: String,
    pub size: u64,
    pub object_format: Option<String>,
    pub object_arch: Option<String>,
    pub build_id: Option<String>,
    pub reason: String,
    pub operator: String,
    pub quarantined_at: String,
    pub removed_from_channels: Vec<String>,
    /// 恢复完成标记；未恢复时为 `None`。
    pub recovered: Option<RecoveryCompletion>,
}

#[derive(Debug, Clone)]
pub struct RecoveryCompletion {
    pub request_id: String,
    pub channel: String,
    pub requester: String,
    pub confirmer: String,
    pub recovered_at: String,
}

impl QuarantineRecord {
    pub fn to_value(&self) -> Value {
        let mut value = json!({
            "versionId": self.version_id,
            "artifact": self.artifact,
            "originalPath": self.original_path,
            "quarantinedPath": self.quarantined_path,
            "sha256": self.sha256,
            "size": self.size,
            "objectFormat": self.object_format,
            "objectArch": self.object_arch,
            "buildId": self.build_id,
            "reason": self.reason,
            "operator": self.operator,
            "quarantinedAt": self.quarantined_at,
            "removedFromChannels": self.removed_from_channels,
            "recovered": Value::Null,
        });
        if let Some(completion) = &self.recovered {
            value["recovered"] = json!({
                "requestId": completion.request_id,
                "channel": completion.channel,
                "requester": completion.requester,
                "confirmer": completion.confirmer,
                "recoveredAt": completion.recovered_at,
            });
        }
        value
    }

    pub fn from_value(value: &Value) -> Result<Self> {
        let get = |key: &str| -> Result<String> {
            value
                .get(key)
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| Error::new("E1901", format!("quarantine 记录缺少字段 {key}")))
        };
        let get_opt = |key: &str| -> Option<String> {
            value
                .get(key)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        };
        let removed_from_channels = value
            .get("removedFromChannels")
            .and_then(Value::as_array)
            .map(|array| {
                array
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let recovered = value
            .get("recovered")
            .filter(|raw| raw.is_object())
            .map(|raw| {
                let field = |key: &str| {
                    raw.get(key)
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned()
                };
                RecoveryCompletion {
                    request_id: field("requestId"),
                    channel: field("channel"),
                    requester: field("requester"),
                    confirmer: field("confirmer"),
                    recovered_at: field("recoveredAt"),
                }
            });
        Ok(QuarantineRecord {
            version_id: get("versionId")?,
            artifact: get("artifact")?,
            original_path: get("originalPath")?,
            quarantined_path: get("quarantinedPath")?,
            sha256: get("sha256")?,
            size: value.get("size").and_then(Value::as_u64).unwrap_or(0),
            object_format: get_opt("objectFormat"),
            object_arch: get_opt("objectArch"),
            build_id: get_opt("buildId"),
            reason: get("reason")?,
            operator: get("operator")?,
            quarantined_at: get("quarantinedAt")?,
            removed_from_channels,
            recovered,
        })
    }
}

/// 恢复申请（recovery-requests/<id>.json），提交后内容不可变。
#[derive(Debug, Clone)]
pub struct RecoveryRequest {
    pub request_id: String,
    pub version_id: String,
    pub target_channel: String,
    pub requester: String,
    pub reason: String,
    pub requested_at: String,
}

impl RecoveryRequest {
    pub fn to_value(&self) -> Value {
        json!({
            "requestId": self.request_id,
            "versionId": self.version_id,
            "targetChannel": self.target_channel,
            "requester": self.requester,
            "reason": self.reason,
            "requestedAt": self.requested_at,
        })
    }

    pub fn from_value(value: &Value) -> Result<Self> {
        let get = |key: &str| -> Result<String> {
            value
                .get(key)
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| Error::new("E1901", format!("recovery request 缺少字段 {key}")))
        };
        Ok(RecoveryRequest {
            request_id: get("requestId")?,
            version_id: get("versionId")?,
            target_channel: get("targetChannel")?,
            requester: get("requester")?,
            reason: get("reason")?,
            requested_at: get("requestedAt")?,
        })
    }
}

/// 第二人结论（recovery-decisions/<requestId>.json），只允许出现一次。
#[derive(Debug, Clone)]
pub struct RecoveryDecision {
    pub request_id: String,
    pub approved: bool,
    pub confirmer: String,
    pub note: String,
    pub decided_at: String,
}

impl RecoveryDecision {
    pub fn to_value(&self) -> Value {
        json!({
            "requestId": self.request_id,
            "approved": self.approved,
            "confirmer": self.confirmer,
            "note": self.note,
            "decidedAt": self.decided_at,
        })
    }

    pub fn from_value(value: &Value) -> Result<Self> {
        let get = |key: &str| -> Result<String> {
            value
                .get(key)
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| Error::new("E1901", format!("recovery decision 缺少字段 {key}")))
        };
        Ok(RecoveryDecision {
            request_id: get("requestId")?,
            approved: value
                .get("approved")
                .and_then(Value::as_bool)
                .ok_or_else(|| Error::new("E1901", "recovery decision 缺少 approved"))?,
            confirmer: get("confirmer")?,
            note: get("note")?,
            decided_at: get("decidedAt")?,
        })
    }
}
