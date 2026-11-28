//! 修复包重新上传时与上一版结构的对比逻辑。

use std::collections::{HashMap, HashSet};

use serde_json::{json, Value};

use crate::inspect::Inspection;

fn member_signature(member: &Value) -> Value {
    json!({
        "kind": member["kind"],
        "mode": member["mode"],
        "size": member["size"],
        "link_target": member["link_target"],
        "content_sha256": member["content_sha256"],
    })
}

fn index_members(members: &[Value]) -> HashMap<String, Value> {
    let mut map = HashMap::new();
    for member in members {
        let key = member["path"]
            .as_str()
            .map(str::to_owned)
            .unwrap_or_default();
        map.insert(key, member.clone());
    }
    map
}

fn finding_paths_by_code(report: &Value) -> HashMap<String, HashSet<String>> {
    let mut map: HashMap<String, HashSet<String>> = HashMap::new();
    if let Some(findings) = report.get("findings").and_then(Value::as_array) {
        for finding in findings {
            let Some(code) = finding.get("code").and_then(Value::as_str) else {
                continue;
            };
            let path = finding
                .get("path")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            map.entry(code.to_owned()).or_default().insert(path);
        }
    }
    map
}

/// 对比当前检查结果与上一版报告。
///
/// 以规范化成员路径为对齐键，输出新增/删除/修改成员，
/// 以及上版问题在本版中仍未消除的残留问题。
pub fn diff_against_previous(current: &Inspection, previous: &Value) -> Value {
    let previous_members = previous
        .get("members")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let previous_map = index_members(&previous_members);
    let current_map = index_members(&current.members);

    let mut added: Vec<String> = Vec::new();
    let mut removed: Vec<String> = Vec::new();
    let mut modified: Vec<Value> = Vec::new();

    for (path, current_member) in &current_map {
        match previous_map.get(path) {
            None => added.push(path.clone()),
            Some(previous_member) => {
                if member_signature(previous_member) != member_signature(current_member) {
                    let mut changes = Vec::new();
                    for field in ["kind", "mode", "size", "link_target", "content_sha256"] {
                        if previous_member[field] != current_member[field] {
                            changes.push(json!({
                                "field": field,
                                "previous": previous_member[field],
                                "current": current_member[field],
                            }));
                        }
                    }
                    modified.push(json!({
                        "path": path,
                        "changes": changes,
                    }));
                }
            }
        }
    }
    for path in previous_map.keys() {
        if !current_map.contains_key(path) {
            removed.push(path.clone());
        }
    }
    added.sort();
    removed.sort();
    modified.sort_by(|left, right| left["path"].as_str().cmp(&right["path"].as_str()));

    let previous_problems = finding_paths_by_code(previous);
    let current_problems = finding_paths_by_code(&json!({ "findings": current.findings }));
    let mut unresolved: Vec<Value> = Vec::new();
    for (code, previous_paths) in &previous_problems {
        let current_paths = current_problems.get(code);
        for path in previous_paths {
            if current_paths.is_some_and(|paths| paths.contains(path)) {
                unresolved.push(json!({
                    "code": code,
                    "path": path,
                }));
            }
        }
    }
    unresolved.sort_by(|left, right| {
        left["code"]
            .as_str()
            .cmp(&right["code"].as_str())
            .then(left["path"].as_str().cmp(&right["path"].as_str()))
    });

    let previous_finding_count = previous
        .get("findings")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    json!({
        "previous_archive": previous.get("archive"),
        "added": added,
        "removed": removed,
        "modified": modified,
        "unresolved_findings": unresolved,
        "summary": {
            "previous_finding_count": previous_finding_count,
            "current_finding_count": current.findings.len(),
            "added_count": added.len(),
            "removed_count": removed.len(),
            "modified_count": modified.len(),
            "unresolved_count": unresolved.len(),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_added_removed_and_unresolved() {
        let previous = json!({
            "archive": { "name": "old.tar" },
            "members": [
                { "path": "a", "kind": "regular", "mode": "644", "size": 1,
                  "link_target": "", "content_sha256": null },
                { "path": "b", "kind": "regular", "mode": "644", "size": 2,
                  "link_target": "", "content_sha256": null }
            ],
            "findings": [
                { "code": "E1001", "path": "/abs" }
            ]
        });
        let current_members = vec![
            json!({ "path": "a", "kind": "regular", "mode": "644", "size": 1,
                     "link_target": "", "content_sha256": null }),
            json!({ "path": "c", "kind": "regular", "mode": "644", "size": 3,
                     "link_target": "", "content_sha256": null }),
        ];
        let inspection = Inspection {
            archive: json!({}),
            members: current_members,
            findings: vec![finding_stub("E1001", "/abs")],
        };
        let diff = diff_against_previous(&inspection, &previous);
        assert_eq!(diff["added"], json!(["c"]));
        assert_eq!(diff["removed"], json!(["b"]));
        assert_eq!(diff["unresolved_findings"][0]["code"], json!("E1001"));
    }

    fn finding_stub(code: &str, path: &str) -> Value {
        json!({ "code": code, "path": path })
    }
}
