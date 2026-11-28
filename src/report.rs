//! 检查报告的组装与序列化。

use serde_json::{json, Value};

use crate::diff;
use crate::inspect::Inspection;

/// 报告 schema 版本：不兼容调整才升大版本，字段追加升小版本。
pub const SCHEMA_VERSION: &str = "1.0";

pub fn build_report(inspection: &Inspection) -> Value {
    let mut code_counts: serde_json::Map<String, Value> = serde_json::Map::new();
    for finding in &inspection.findings {
        if let Some(code) = finding.get("code").and_then(Value::as_str) {
            let entry = code_counts
                .entry(code.to_owned())
                .or_insert_with(|| json!(0u64));
            *entry = json!(entry.as_u64().unwrap_or(0) + 1);
        }
    }
    json!({
        "schema_version": SCHEMA_VERSION,
        "archive": inspection.archive,
        "summary": {
            "member_count": inspection.members.len(),
            "finding_count": inspection.findings.len(),
            "finding_counts_by_code": Value::Object(code_counts),
            "ok": inspection.findings.is_empty(),
        },
        "members": inspection.members,
        "findings": inspection.findings,
    })
}

/// 附带与上一版结构对比结果的报告。
pub fn build_report_with_diff(inspection: &Inspection, previous: &Value) -> Value {
    let mut report = build_report(inspection);
    let structure_diff = diff::diff_against_previous(inspection, previous);
    report["structure_diff"] = structure_diff;
    report
}
