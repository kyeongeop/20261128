//! 压缩包结构检查主流程：解析成员树并按固定顺序执行五项检查。

use std::collections::HashMap;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::error_code;
use crate::object_meta;
use crate::path_check;
use crate::perm_check;
use crate::tar::{self, MemberKind, ParsedTar, TarError};

#[derive(Debug, Clone)]
pub struct Inspection {
    pub archive: Value,
    pub members: Vec<Value>,
    pub findings: Vec<Value>,
}

fn kind_label(kind: MemberKind) -> &'static str {
    match kind {
        MemberKind::Regular => "regular",
        MemberKind::HardLink => "hard_link",
        MemberKind::SymbolicLink => "symbolic_link",
        MemberKind::CharDevice => "char_device",
        MemberKind::BlockDevice => "block_device",
        MemberKind::Directory => "directory",
        MemberKind::Fifo => "fifo",
        MemberKind::Metadata => "metadata",
    }
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn finding(code: &str, member_index: u64, path: &str, detail: Value) -> Value {
    let (severity, message) = error_code::describe(code).expect("all codes are documented");
    json!({
        "code": code,
        "severity": severity,
        "message": message,
        "member_index": member_index,
        "path": path,
        "detail": detail,
    })
}

fn map_tar_error(error: &TarError, parsed: &ParsedTar) -> Value {
    let member_index = match error {
        TarError::BadChecksum(index) | TarError::BadNumber(_, index) => *index,
        TarError::UnexpectedEof | TarError::EntryTooLarge(_) => parsed.members.len() as u64,
        TarError::TrailingGarbage => parsed
            .members
            .last()
            .map(|member| member.index + 1)
            .unwrap_or(0),
    };
    finding(
        error_code::MALFORMED_ARCHIVE,
        member_index,
        "",
        json!({ "reason": error.to_string() }),
    )
}

/// 对 tar 字节流执行完整检查。
pub fn inspect_tar(bytes: &[u8], archive_name: &str) -> Inspection {
    let archive_hash = sha256_hex(bytes);
    let mut findings: Vec<Value> = Vec::new();
    let mut members_json: Vec<Value> = Vec::new();
    let mut first_index_by_key: HashMap<String, u64> = HashMap::new();

    let parsed = match tar::parse_tar(bytes) {
        Ok(parsed) => parsed,
        Err(error) => {
            let empty = ParsedTar {
                members: Vec::new(),
                archive_size: bytes.len() as u64,
            };
            findings.push(map_tar_error(&error, &empty));
            return Inspection {
                archive: json!({
                    "name": archive_name,
                    "sha256": archive_hash,
                    "size": bytes.len(),
                    "member_count": 0,
                }),
                members: members_json,
                findings,
            };
        }
    };

    for member in &parsed.members {
        let path = member.raw_path.clone();

        // 1. 绝对路径
        if path_check::is_absolute(&path) {
            findings.push(finding(
                error_code::ABSOLUTE_PATH,
                member.index,
                &path,
                json!({ "raw_path": path }),
            ));
        }

        // 2. 路径穿越与规范化键
        let normalized = path_check::normalize(&path);
        if normalized == path_check::Normalized::Escapes {
            findings.push(finding(
                error_code::PATH_TRAVERSAL,
                member.index,
                &path,
                json!({ "raw_path": path }),
            ));
        }

        // 3. 符号链接/硬链接目标
        if matches!(member.kind, MemberKind::SymbolicLink | MemberKind::HardLink) {
            let verdict = path_check::evaluate_link(&path, &member.raw_link);
            match verdict {
                path_check::LinkVerdict::Absolute => findings.push(finding(
                    error_code::LINK_TARGET_ESCAPE,
                    member.index,
                    &path,
                    json!({
                        "link_target": member.raw_link,
                        "reason": "链接目标为绝对路径",
                    }),
                )),
                path_check::LinkVerdict::Escapes => findings.push(finding(
                    error_code::LINK_TARGET_ESCAPE,
                    member.index,
                    &path,
                    json!({
                        "link_target": member.raw_link,
                        "reason": "相对链接目标穿越压缩包根目录",
                    }),
                )),
                path_check::LinkVerdict::Inside(_) => {}
            }
        }

        // 4. 重复路径（仅对可定位到包内的路径生效）
        if let Some(key) = path_check::duplicate_key(&path) {
            if let Some(first_index) = first_index_by_key.get(&key) {
                findings.push(finding(
                    error_code::DUPLICATE_PATH,
                    member.index,
                    &path,
                    json!({
                        "normalized_path": key,
                        "first_member_index": first_index,
                    }),
                ));
            } else {
                first_index_by_key.insert(key.clone(), member.index);
            }
        }

        // 5. 异常权限（符号链接的模式位在解压时被忽略，不参与检查）
        if member.kind != MemberKind::SymbolicLink {
            let reasons = perm_check::permission_reasons(member);
            if !reasons.is_empty() {
                findings.push(finding(
                    error_code::ABNORMAL_PERMISSION,
                    member.index,
                    &path,
                    json!({
                        "mode": format!("{:04o}", member.mode),
                        "reasons": reasons,
                    }),
                ));
            }
        }

        let content_sha256 = if member.kind == MemberKind::Regular {
            Some(sha256_hex(&member.data))
        } else {
            None
        };
        let binary = if member.kind == MemberKind::Regular {
            object_meta::inspect(&member.data).map(|meta| object_meta::to_json(&meta))
        } else {
            None
        };
        let normalized_path = match normalized {
            path_check::Normalized::Inside(value) => Some(value),
            path_check::Normalized::Escapes => None,
        };

        members_json.push(json!({
            "index": member.index,
            "path": path,
            "normalized_path": normalized_path,
            "kind": kind_label(member.kind),
            "mode": format!("{:04o}", member.mode),
            "uid": member.uid,
            "gid": member.gid,
            "size": member.size,
            "link_target": member.raw_link,
            "content_sha256": content_sha256,
            "binary": binary,
        }));
    }

    Inspection {
        archive: json!({
            "name": archive_name,
            "sha256": archive_hash,
            "size": bytes.len(),
            "member_count": parsed.members.len(),
        }),
        members: members_json,
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_is_stable() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}
