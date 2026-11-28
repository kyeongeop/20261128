use std::collections::BTreeMap;
use std::path::Path;

use serde_json::json;

use crate::classify::{Category, FileDiff};
use crate::error::{AppError, ErrorCode, Result};
use crate::exceptions::Exception;
use crate::inventory::Inventory;

pub struct ReportData<'a> {
    pub left: &'a Inventory,
    pub right: &'a Inventory,
    pub diffs: &'a [FileDiff],
    pub active_exceptions: &'a [Exception],
    pub expired_exceptions: &'a [Exception],
    pub generated_at: i64,
}

pub fn category_counts(diffs: &[FileDiff]) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for d in diffs {
        *counts.entry(d.category.as_str().to_string()).or_insert(0) += 1;
    }
    counts
}

pub fn uncovered_unexplained(diffs: &[FileDiff]) -> usize {
    diffs.iter().filter(|d| d.exception.is_none()).count()
}

pub fn write_reports(out_dir: &Path, data: &ReportData) -> Result<()> {
    std::fs::create_dir_all(out_dir).map_err(|e| {
        AppError::new(
            ErrorCode::ReportWrite,
            format!("cannot create {}: {e}", out_dir.display()),
        )
    })?;
    let json_path = out_dir.join("comparison.json");
    let html_path = out_dir.join("index.html");
    std::fs::write(&json_path, serde_json::to_string_pretty(&build_json(data)).unwrap())
        .map_err(|e| {
            AppError::new(
                ErrorCode::ReportWrite,
                format!("cannot write {}: {e}", json_path.display()),
            )
        })?;
    std::fs::write(&html_path, build_html(data)).map_err(|e| {
        AppError::new(
            ErrorCode::ReportWrite,
            format!("cannot write {}: {e}", html_path.display()),
        )
    })?;
    Ok(())
}

pub fn build_json(data: &ReportData) -> serde_json::Value {
    let lm = &data.left.manifest;
    let rm = &data.right.manifest;
    json!({
        "schema_version": 1,
        "generated_at": data.generated_at,
        "left": manifest_json(data.left),
        "right": manifest_json(data.right),
        "manifest_comparison": {
            "same_commit": lm.commit == rm.commit,
            "same_source_digest": lm.source_digest == rm.source_digest,
            "same_toolchain": lm.toolchain == rm.toolchain,
        },
        "summary": {
            "files_left": data.left.files.len(),
            "files_right": data.right.files.len(),
            "differences": data.diffs.len(),
            "by_category": category_counts(data.diffs),
            "uncovered": uncovered_unexplained(data.diffs),
        },
        "differences": data.diffs,
        "exceptions": {
            "active": data.active_exceptions,
            "expired": data.expired_exceptions,
        },
    })
}

fn manifest_json(inv: &Inventory) -> serde_json::Value {
    let m = &inv.manifest;
    json!({
        "root": inv.root.display().to_string(),
        "commit": m.commit,
        "source_digest": m.source_digest,
        "builder": m.builder,
        "toolchain": {
            "name": m.toolchain.name,
            "version": m.toolchain.version,
            "linker": m.toolchain.linker,
        },
    })
}

const CATEGORY_LABELS: &[(Category, &str)] = &[
    (Category::Source, "源码差异"),
    (Category::Toolchain, "工具链差异"),
    (Category::VolatileMetadata, "已知可变元数据"),
    (Category::Unexplained, "未解释差异"),
];

pub fn build_html(data: &ReportData) -> String {
    let lm = &data.left.manifest;
    let rm = &data.right.manifest;
    let counts = category_counts(data.diffs);
    let mut out = String::new();
    out.push_str("<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">");
    out.push_str("<title>可重复构建对比</title><style>");
    out.push_str(CSS);
    out.push_str("</style></head><body>");
    out.push_str("<h1>可重复构建对比</h1>");
    out.push_str(&format!(
        "<p class=\"meta\">左构建机 <b>{}</b> vs 右构建机 <b>{}</b> · 提交 <code>{}</code></p>",
        esc(&lm.builder),
        esc(&rm.builder),
        esc(&lm.commit)
    ));

    out.push_str("<h2>摘要</h2><table><tr><th>类别</th><th>数量</th></tr>");
    for (cat, label) in CATEGORY_LABELS {
        let n = counts.get(cat.as_str()).copied().unwrap_or(0);
        out.push_str(&format!(
            "<tr class=\"cat-{}\"><td>{}</td><td>{}</td></tr>",
            cat.as_str(),
            label,
            n
        ));
    }
    out.push_str("</table>");

    out.push_str("<h2>构建清单对比</h2><table>");
    out.push_str("<tr><th></th><th>左</th><th>右</th></tr>");
    out.push_str(&row("提交", &lm.commit, &rm.commit));
    out.push_str(&row("源码摘要", &lm.source_digest, &rm.source_digest));
    out.push_str(&row(
        "工具链",
        &format!("{} {}", lm.toolchain.name, lm.toolchain.version),
        &format!("{} {}", rm.toolchain.name, rm.toolchain.version),
    ));
    out.push_str("</table>");

    out.push_str("<h2>文件差异</h2>");
    if data.diffs.is_empty() {
        out.push_str("<p>两次构建完全一致。</p>");
    } else {
        out.push_str("<table><tr><th>路径</th><th>类别</th><th>大小(左/右)</th><th>SHA-256(左/右)</th><th>说明</th><th>例外</th></tr>");
        for d in data.diffs {
            let label = CATEGORY_LABELS
                .iter()
                .find(|(c, _)| *c == d.category)
                .map(|(_, l)| *l)
                .unwrap_or("?");
            let sizes = format!(
                "{} / {}",
                d.left_size.map(|v| v.to_string()).unwrap_or("-".into()),
                d.right_size.map(|v| v.to_string()).unwrap_or("-".into())
            );
            let hashes = format!(
                "<code>{}</code><br><code>{}</code>",
                short_hash(d.left_sha256.as_deref()),
                short_hash(d.right_sha256.as_deref())
            );
            let exc = d.exception.clone().unwrap_or_else(|| "-".to_string());
            out.push_str(&format!(
                "<tr class=\"cat-{}\"><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                d.category.as_str(),
                esc(&d.path),
                label,
                esc(&sizes),
                hashes,
                esc(&d.detail),
                esc(&exc)
            ));
        }
        out.push_str("</table>");
    }

    out.push_str("<h2>例外</h2>");
    out.push_str("<h3>生效中</h3>");
    out.push_str(&exceptions_table(data.active_exceptions));
    out.push_str("<h3>已过期（不再生效）</h3>");
    out.push_str(&exceptions_table(data.expired_exceptions));
    out.push_str("</body></html>");
    out
}

fn exceptions_table(list: &[Exception]) -> String {
    if list.is_empty() {
        return "<p>无</p>".to_string();
    }
    let mut out = String::from(
        "<table><tr><th>ID</th><th>类别</th><th>路径模式</th><th>原因</th><th>创建人</th><th>过期时间</th></tr>",
    );
    for e in list {
        out.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(&e.id),
            esc(&e.category),
            esc(&e.path_pattern),
            esc(&e.reason),
            esc(&e.created_by),
            esc(&e.expires_at)
        ));
    }
    out.push_str("</table>");
    out
}

fn row(label: &str, left: &str, right: &str) -> String {
    let class = if left == right { "same" } else { "diff" };
    format!(
        "<tr class=\"{class}\"><td>{label}</td><td><code>{}</code></td><td><code>{}</code></td></tr>",
        esc(left),
        esc(right)
    )
}

fn short_hash(hash: Option<&str>) -> String {
    match hash {
        Some(h) => esc(&h[..h.len().min(16)]),
        None => "-".to_string(),
    }
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

const CSS: &str = "body{font-family:system-ui,sans-serif;margin:2rem;color:#1a1a1a}\
table{border-collapse:collapse;margin-bottom:1.5rem;width:100%}\
th,td{border:1px solid #ccc;padding:.35rem .6rem;text-align:left;font-size:.9rem}\
th{background:#f0f0f0}\
.cat-source td:first-child{border-left:4px solid #d73a49}\
.cat-toolchain td:first-child{border-left:4px solid #e36209}\
.cat-volatile_metadata td:first-child{border-left:4px solid #6f42c1}\
.cat-unexplained td:first-child{border-left:4px solid #b31d28;background:#ffeef0}\
tr.diff td{background:#fff5b1}\
.meta{color:#555}";
