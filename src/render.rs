//! Deterministic JSON report and HTML release page rendering.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::error::{ProvenanceError, ProvenanceResult, REPORT_WRITE};
use crate::model::{
    ChainLink, ChainStatus, CheckOutcome, MaterialEvidence, Problem, VerificationReport,
    VerificationStatus,
};

pub const JSON_FILE_NAME: &str = "provenance-report.json";
pub const HTML_FILE_NAME: &str = "index.html";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportPaths {
    pub json: PathBuf,
    pub html: PathBuf,
}

pub fn report_json(report: &VerificationReport) -> String {
    let value = report_value(report);
    serde_json::to_string_pretty(&value).expect("report values are serializable")
}

pub fn write_report(report: &VerificationReport, out_dir: &Path) -> ProvenanceResult<ReportPaths> {
    fs::create_dir_all(out_dir)
        .map_err(|err| ProvenanceError::io(REPORT_WRITE, "cannot create report directory", err))?;
    let json_path = out_dir.join(JSON_FILE_NAME);
    let html_path = out_dir.join(HTML_FILE_NAME);
    write_atomic(&json_path, report_json(report).as_bytes())?;
    write_atomic(&html_path, render_html(report).as_bytes())?;
    Ok(ReportPaths {
        json: json_path,
        html: html_path,
    })
}

fn write_atomic(path: &Path, bytes: &[u8]) -> ProvenanceResult<()> {
    let temp = path.with_extension("tmp");
    fs::write(&temp, bytes)
        .map_err(|err| ProvenanceError::io(REPORT_WRITE, "cannot write report", err))?;
    fs::rename(&temp, path)
        .map_err(|err| ProvenanceError::io(REPORT_WRITE, "cannot finalize report", err))
}

fn report_value(report: &VerificationReport) -> Value {
    json!({
        "schema_version": report.schema_version,
        "package": report.package,
        "version": report.version,
        "status": report.status.as_str(),
        "expected_builder": report.expected_builder,
        "artifact": {
            "path": report.artifact.path,
            "file_name": report.artifact.file_name,
            "size": report.artifact.size,
            "sha256": report.artifact.sha256,
            "format": report.artifact.format,
            "architecture": report.artifact.architecture,
        },
        "provenance": {
            "path": report.provenance_path,
            "format": report.provenance_format,
        },
        "checks": {
            "artifact_digest": outcome_value(&report.artifact_digest),
            "builder": {
                "expected": report.builder.expected,
                "declared": report.builder.declared,
                "trusted": report.builder.trusted,
                "status": report.builder.outcome.status.as_str(),
                "summary": report.builder.outcome.summary,
            },
            "material_digest": outcome_value(&report.material_digest),
        },
        "materials": report.materials.iter().map(material_value).collect::<Vec<_>>(),
        "verification_chain": report.chain.iter().map(chain_value).collect::<Vec<_>>(),
        "problems": report.problems.iter().map(problem_value).collect::<Vec<_>>(),
    })
}

fn outcome_value(outcome: &CheckOutcome) -> Value {
    json!({
        "status": outcome.status.as_str(),
        "summary": outcome.summary,
        "problems": outcome.problems.iter().map(problem_value).collect::<Vec<_>>(),
    })
}

fn material_value(material: &MaterialEvidence) -> Value {
    json!({
        "uri": material.uri,
        "declared_sha256": material.declared_sha256,
        "local_path": material.local_path,
        "actual_sha256": material.actual_sha256,
        "status": material.status.as_str(),
        "detail": material.detail,
    })
}

fn chain_value(link: &ChainLink) -> Value {
    json!({
        "stage": link.stage,
        "title": link.title,
        "status": link.status.as_str(),
        "detail": link.detail,
    })
}

fn problem_value(problem: &Problem) -> Value {
    json!({
        "code": problem.code,
        "label": problem.label(),
        "message": problem.message,
    })
}

pub fn render_html(report: &VerificationReport) -> String {
    let mut html = String::with_capacity(12 * 1024);
    html.push_str(
        r#"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>来源证明验证</title>
<style>
:root{color-scheme:light;--ink:#17202a;--muted:#61707f;--line:#d8e0e8;--bg:#f5f8fb;--card:#fff;--pass:#16794b;--pass-bg:#e8f7ef;--fail:#a72a2a;--fail-bg:#fdecec;--pend:#8a5a00;--pend-bg:#fff4d6;--info:#315d8a;--info-bg:#eaf2fb}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:1080px;margin:0 auto;padding:32px 20px 56px}
.eyebrow{color:var(--muted);font-size:12px;letter-spacing:.12em;text-transform:uppercase}
h1{margin:4px 0 8px;font-size:30px}h2{margin:0 0 14px;font-size:19px}h3{margin:0;font-size:16px}
.lede{color:var(--muted);margin:0 0 24px}.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:22px;margin-top:18px;box-shadow:0 1px 2px rgba(23,32,42,.04)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:14px}.fact{padding:12px 14px;background:#f8fafc;border:1px solid #e8eef4;border-radius:10px}
.fact dt{color:var(--muted);font-size:12px}.fact dd{margin:5px 0 0;font-weight:650;word-break:break-all;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px}
.badge{display:inline-block;border-radius:999px;padding:6px 12px;font-weight:700;font-size:13px;white-space:nowrap}
.state-pass{background:var(--pass-bg);color:var(--pass)}.state-fail{background:var(--fail-bg);color:var(--fail)}.state-pending{background:var(--pend-bg);color:var(--pend)}.state-info{background:var(--info-bg);color:var(--info)}
.status-line{display:flex;align-items:center;gap:12px;flex-wrap:wrap}.status-line p{margin:0;color:var(--muted)}
.chain{list-style:none;padding:0;margin:0;display:grid;gap:10px}
.chain-link{display:grid;grid-template-columns:34px minmax(0,1fr) auto;gap:12px;align-items:start;border:1px solid var(--line);border-radius:11px;padding:13px;background:#fff;position:relative}
.chain-link:not(:last-child)::after{content:"";position:absolute;left:29px;bottom:-11px;height:11px;width:1px;background:var(--line)}
.marker{width:30px;height:30px;border-radius:50%;display:grid;place-items:center;font-weight:800;background:#edf2f7;color:var(--muted)}
.chain-link.state-pass .marker{background:var(--pass-bg);color:var(--pass)}.chain-link.state-fail .marker{background:var(--fail-bg);color:var(--fail)}.chain-link.state-pending .marker{background:var(--pend-bg);color:var(--pend)}.chain-link.state-info .marker{background:var(--info-bg);color:var(--info)}
.chain-detail{margin:4px 0 0;color:var(--muted);word-break:break-word}
.stage{font-size:11px;color:var(--muted);letter-spacing:.08em;text-transform:uppercase}
.small-badge{font-size:12px;padding:4px 9px}.table-wrap{overflow:auto}table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:10px 8px;border-bottom:1px solid var(--line);vertical-align:top}th{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;word-break:break-all}
.problem{display:grid;grid-template-columns:110px minmax(0,1fr);gap:10px;padding:10px 0;border-bottom:1px solid var(--line)}.problem:last-child{border-bottom:0}.problem-code{font-weight:800;color:var(--fail)}
.notice{border-left:4px solid var(--pend);background:var(--pend-bg);color:#5f3d00;padding:12px 14px;border-radius:8px;margin:0 0 18px}.muted{color:var(--muted)}
@media(max-width:640px){.chain-link{grid-template-columns:30px minmax(0,1fr)}.chain-link .badge{grid-column:2}.problem{grid-template-columns:1fr}}
</style>
</head>
<body>
<main>
"#,
    );
    html.push_str("<div class=\"eyebrow\">Release artifact management / provenance</div>\n");
    html.push_str(&format!(
        "<h1>{} {}</h1>\n",
        escape_html(&report.package),
        escape_html(&report.version)
    ));
    html.push_str(
        "<p class=\"lede\">该页面从本地来源证明文件重建验证链：材料摘要 → 构建器标识 → 产物摘要。</p>\n",
    );
    html.push_str("<div class=\"status-line\">");
    html.push_str(&format!(
        "<span class=\"badge {}\" data-status=\"{}\">{}</span>",
        status_class(report.status),
        report.status.as_str(),
        status_label(report.status)
    ));
    html.push_str(&format!(
        "<p>{}</p></div>\n",
        escape_html(status_detail(report.status))
    ));
    if report.status == VerificationStatus::ManualReview {
        html.push_str(
            "<div class=\"notice\" role=\"status\">未知格式或缺失的可核对证据不会被视为已确认；请人工确认来源证明后再放行。</div>\n",
        );
    }

    html.push_str("<section class=\"card\"><h2>摘要</h2><dl class=\"grid\">");
    fact(&mut html, "期望构建器", &report.expected_builder);
    fact(&mut html, "来源证明格式", &report.provenance_format);
    fact(&mut html, "产物文件", &report.artifact.file_name);
    fact(&mut html, "产物 SHA-256", &report.artifact.sha256);
    fact(
        &mut html,
        "产物格式",
        &format!(
            "{} / {} / {} bytes",
            report.artifact.format, report.artifact.architecture, report.artifact.size
        ),
    );
    fact(&mut html, "来源证明文件", &report.provenance_path);
    html.push_str("</dl></section>\n");

    html.push_str("<section class=\"card\"><h2>验证链</h2><ol class=\"chain\">");
    for (index, link) in report.chain.iter().enumerate() {
        chain_link(&mut html, index + 1, link);
    }
    html.push_str("</ol></section>\n");

    html.push_str("<section class=\"card\"><h2>材料摘要</h2><div class=\"table-wrap\"><table><thead><tr><th>材料</th><th>声明 SHA-256</th><th>本地 SHA-256</th><th>状态</th></tr></thead><tbody>");
    if report.materials.is_empty() {
        html.push_str("<tr><td colspan=\"4\" class=\"muted\">来源证明未声明材料。</td></tr>");
    } else {
        for material in &report.materials {
            material_row(&mut html, material);
        }
    }
    html.push_str("</tbody></table></div></section>\n");

    if !report.problems.is_empty() {
        html.push_str("<section class=\"card\"><h2>问题与稳定错误码</h2>");
        for problem in &report.problems {
            html.push_str(&format!(
                "<div class=\"problem\"><code class=\"problem-code\">{}</code><div>{}</div></div>",
                escape_html(&problem.label()),
                escape_html(&problem.message)
            ));
        }
        html.push_str("</section>\n");
    }
    html.push_str(
        "<p class=\"muted\">验证链仅依据仓库内上传的本地来源证明、材料与产物计算；未知格式不会被解释为可信字段。</p>\n</main></body></html>\n",
    );
    html
}

fn fact(html: &mut String, label: &str, value: &str) {
    html.push_str(&format!(
        "<div class=\"fact\"><dt>{}</dt><dd>{}</dd></div>",
        escape_html(label),
        escape_html(value)
    ));
}

fn chain_link(html: &mut String, index: usize, link: &ChainLink) {
    html.push_str(&format!(
        "<li class=\"chain-link {}\" data-stage=\"{}\" data-status=\"{}\"><span class=\"marker\">{index}</span><div><div class=\"stage\">{}</div><h3>{}</h3><p class=\"chain-detail\">{}</p></div><span class=\"badge small-badge {}\">{}</span></li>",
        chain_class(link.status),
        escape_html(&link.stage),
        link.status.as_str(),
        escape_html(&link.stage),
        escape_html(&link.title),
        escape_html(&link.detail),
        chain_class(link.status),
        status_label_for_chain(link.status)
    ));
}

fn material_row(html: &mut String, material: &MaterialEvidence) {
    let declared = material.declared_sha256.as_deref().unwrap_or("unknown");
    let actual = material.actual_sha256.as_deref().unwrap_or("—");
    let local = material.local_path.as_deref().unwrap_or("");
    html.push_str(&format!(
        "<tr><td><div>{}</div><code class=\"muted\">{}</code><div class=\"muted\">{}</div></td><td><code>{}</code></td><td><code>{}</code></td><td><span class=\"badge small-badge {}\">{}</span></td></tr>",
        escape_html(&material.uri),
        escape_html(local),
        escape_html(&material.detail),
        escape_html(declared),
        escape_html(actual),
        chain_class(material.status),
        status_label_for_chain(material.status)
    ));
}

fn status_class(status: VerificationStatus) -> &'static str {
    match status {
        VerificationStatus::Verified => "state-pass",
        VerificationStatus::ManualReview => "state-pending",
        VerificationStatus::Failed => "state-fail",
    }
}

fn chain_class(status: ChainStatus) -> &'static str {
    match status {
        ChainStatus::Passed => "state-pass",
        ChainStatus::Failed => "state-fail",
        ChainStatus::Pending => "state-pending",
        ChainStatus::Info => "state-info",
    }
}

fn status_label(status: VerificationStatus) -> &'static str {
    match status {
        VerificationStatus::Verified => "验证通过",
        VerificationStatus::ManualReview => "待人工确认",
        VerificationStatus::Failed => "验证失败",
    }
}

fn status_detail(status: VerificationStatus) -> &'static str {
    match status {
        VerificationStatus::Verified => "三个信任锚点全部匹配，产物可进入稳定通道。",
        VerificationStatus::ManualReview => "证据不足，发布页不会把该版本标记为已验证。",
        VerificationStatus::Failed => "至少一个信任锚点不匹配，产物不得进入稳定通道。",
    }
}

fn status_label_for_chain(status: ChainStatus) -> &'static str {
    match status {
        ChainStatus::Passed => "通过",
        ChainStatus::Failed => "未通过",
        ChainStatus::Pending => "待人工确认",
        ChainStatus::Info => "已声明",
    }
}

pub fn escape_html(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            other => escaped.push(other),
        }
    }
    escaped
}
