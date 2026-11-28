//! 恢复流程：申请 -> 第二人确认 -> 恢复到指定渠道。

use std::fs;

use serde_json::{json, Value};

use crate::error::{Error, Result};
use crate::inspect::verify_sha256;
use crate::model::{RecoveryCompletion, RecoveryDecision, RecoveryRequest};
use crate::store::{
    unique_nanos, utc_now, validate_identity, validate_simple_name, write_json_atomic,
    ArtifactStore, RecoveryDecisionInput, RecoveryRequestInput,
};

/// 一次恢复的完整视图：申请、结论以及恢复后的渠道（若已恢复）。
#[derive(Debug, Clone)]
pub struct RecoveryCase {
    pub request: RecoveryRequest,
    pub decision: Option<RecoveryDecision>,
}

impl ArtifactStore {
    /// 提交恢复申请（第一人发起，不改变下载入口与隔离包）。
    pub fn request_recovery(&self, input: &RecoveryRequestInput) -> Result<RecoveryRequest> {
        validate_identity(&input.requester)?;
        validate_simple_name(&input.version_id, "版本标识")?;
        let catalog = self.load_catalog()?;
        if !catalog.channels.contains_key(&input.target_channel) {
            return Err(Error::unknown_channel(&input.target_channel));
        }
        let record = self
            .active_quarantine(&input.version_id)?
            .ok_or_else(|| Error::not_quarantined(&input.version_id))?;
        if let Some(existing) = self.pending_request(&input.version_id)? {
            return Err(Error::duplicate_recovery_request(&existing.request_id));
        }
        if input.reason.trim().is_empty() {
            return Err(Error::new("E1905", "恢复申请原因不能为空"));
        }

        let request_id = format!(
            "rr-{}-{}-{}",
            record.quarantined_at,
            unique_nanos(),
            short_hash(&record.sha256)
        );
        let request = RecoveryRequest {
            request_id: request_id.clone(),
            version_id: input.version_id.clone(),
            target_channel: input.target_channel.clone(),
            requester: input.requester.clone(),
            reason: input.reason.clone(),
            requested_at: utc_now(),
        };
        write_json_atomic(&self.request_path(&request_id), &request.to_value())?;
        Ok(request)
    }

    /// 第二人处理恢复申请。拒绝仅留痕；批准则校验证据并恢复到目标渠道。
    pub fn decide_recovery(
        &self,
        input: &RecoveryDecisionInput,
    ) -> Result<(RecoveryDecision, Option<Value>)> {
        validate_identity(&input.confirmer)?;
        validate_simple_name(&input.request_id, "恢复申请")?;
        let request_value = read_request(&self.request_path(&input.request_id))?;
        let request = RecoveryRequest::from_value(&request_value)?;
        let decision_path = self.decision_path(&input.request_id);
        if decision_path.is_file() {
            return Err(Error::recovery_request_decided(&input.request_id));
        }
        if input.confirmer == request.requester {
            return Err(Error::same_person_not_allowed(&input.confirmer));
        }

        let decision = RecoveryDecision {
            request_id: input.request_id.clone(),
            approved: input.approved,
            confirmer: input.confirmer.clone(),
            note: input.note.clone(),
            decided_at: utc_now(),
        };
        write_json_atomic(&decision_path, &decision.to_value())?;

        if !input.approved {
            return Ok((decision, None));
        }

        let entry = self.restore_after_approval(&request, &decision)?;
        Ok((decision, Some(entry)))
    }

    fn restore_after_approval(
        &self,
        request: &RecoveryRequest,
        decision: &RecoveryDecision,
    ) -> Result<Value> {
        let mut record = self
            .active_quarantine(&request.version_id)?
            .ok_or_else(|| Error::not_quarantined(&request.version_id))?;
        let catalog = self.load_catalog()?;
        if !catalog.channels.contains_key(&request.target_channel) {
            return Err(Error::unknown_channel(&request.target_channel));
        }
        if catalog.channel_has_version(&request.target_channel, &request.version_id) {
            return Err(Error::channel_already_present(
                &request.target_channel,
                &request.version_id,
            ));
        }

        let qroot = self.quarantine_dir(&record.version_id);
        let package_dir = qroot.join("package");
        let mut files = Vec::new();
        for entry in fs::read_dir(&package_dir)? {
            let entry = entry?;
            if entry.file_type()?.is_file() {
                files.push(entry.path());
            }
        }
        let quarantined_file = match files.len() {
            1 => files.remove(0),
            _ => {
                return Err(Error::new(
                    "E1904",
                    format!("隔离包目录内容异常: {}", package_dir.display()),
                ))
            }
        };
        // 恢复前用隔离证据中的哈希校验原始包，任何篡改都阻断恢复。
        verify_sha256(&quarantined_file, &record.sha256)?;

        let original_file = self.root.join(&record.original_path);
        if let Some(parent) = original_file.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::rename(&quarantined_file, &original_file)?;

        let mut catalog = self.load_catalog()?;
        let entry = json!({
            "versionId": record.version_id,
            "artifact": record.artifact,
            "packagePath": record.original_path,
            "recoveredFromQuarantine": true,
            "recoveryRequestId": request.request_id,
            "recoveredBy": decision.confirmer,
            "recoveredAt": decision.decided_at,
        });
        catalog.add_entry(&request.target_channel, entry.clone())?;
        self.save_catalog(&catalog)?;

        record.recovered = Some(RecoveryCompletion {
            request_id: request.request_id.clone(),
            channel: request.target_channel.clone(),
            requester: request.requester.clone(),
            confirmer: decision.confirmer.clone(),
            recovered_at: decision.decided_at.clone(),
        });
        write_json_atomic(
            &self.quarantine_record_path(&record.version_id),
            &record.to_value(),
        )?;
        Ok(entry)
    }

    /// 查找某版本尚未有结论的恢复申请。
    pub fn pending_request(&self, version_id: &str) -> Result<Option<RecoveryRequest>> {
        let dir = self.root.join("recovery/requests");
        if !dir.is_dir() {
            return Ok(None);
        }
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
                continue;
            }
            let request = RecoveryRequest::from_value(&read_request(&path)?)?;
            if request.version_id == version_id
                && !self.decision_path(&request.request_id).is_file()
            {
                return Ok(Some(request));
            }
        }
        Ok(None)
    }

    /// 列出全部恢复申请及其结论。
    pub fn list_recovery_cases(&self) -> Result<Vec<RecoveryCase>> {
        let dir = self.root.join("recovery/requests");
        let mut cases = Vec::new();
        if dir.is_dir() {
            for entry in fs::read_dir(&dir)? {
                let entry = entry?;
                let path = entry.path();
                if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
                    continue;
                }
                let request = RecoveryRequest::from_value(&read_request(&path)?)?;
                let decision_path = self.decision_path(&request.request_id);
                let decision = if decision_path.is_file() {
                    Some(RecoveryDecision::from_value(&read_decision(
                        &decision_path,
                    )?)?)
                } else {
                    None
                };
                cases.push(RecoveryCase { request, decision });
            }
        }
        cases.sort_by(|a, b| a.request.request_id.cmp(&b.request.request_id));
        Ok(cases)
    }
}

fn read_request(path: &std::path::Path) -> Result<Value> {
    if !path.is_file() {
        let id = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        return Err(Error::recovery_request_not_found(id));
    }
    let bytes = fs::read(path)?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn read_decision(path: &std::path::Path) -> Result<Value> {
    let bytes = fs::read(path)?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn short_hash(sha256: &str) -> &str {
    sha256.get(..12).unwrap_or(sha256)
}
