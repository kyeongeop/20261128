//! JSON and HTML rendering of gate reports.

use serde_json::{Value, json};

use crate::model::{CheckResult, GateReport, TargetReport};

/// Render the gate report as a stable, machine-readable JSON document.
pub fn to_json(report: &GateReport) -> Value {
    let failed: Vec<&TargetReport> = report.failed_files();
    json!({
        "schema": "release-gate/v1",
        "package": report.package,
        "verdict": if report.passes() { "pass" } else { "fail" },
        "failed_files": failed.iter().map(|t| t.path.clone()).collect::<Vec<_>>(),
        "targets": report.targets.iter().map(target_json).collect::<Vec<_>>(),
    })
}

fn target_json(target: &TargetReport) -> Value {
    json!({
        "path": target.path,
        "kind": target.kind.as_str(),
        "size": target.size,
        "sha256": target.sha256,
        "verdict": if target.passes() { "pass" } else { "fail" },
        "checks": target.checks.iter().map(check_json).collect::<Vec<_>>(),
    })
}

fn check_json(check: &CheckResult) -> Value {
    json!({
        "id": check.id.as_str(),
        "status": check.status.as_str(),
        "required": check.required,
        "detail": check.detail,
        "evidence": check.evidence,
    })
}

/// Render a self-contained HTML page. Failing files are listed explicitly
/// at the top so release reviewers can act on them.
pub fn to_html(report: &GateReport) -> String {
    let verdict = if report.passes() { "PASS" } else { "FAIL" };
    let mut html = String::new();
    html.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
    html.push_str("<title>Release hardening gate</title>\n");
    html.push_str("<style>body{font-family:sans-serif;margin:2em}table{border-collapse:collapse}");
    html.push_str("td,th{border:1px solid #ccc;padding:4px 10px;text-align:left}");
    html.push_str(".pass{color:#137333}.fail{color:#c5221f}.unknown{color:#b06000}</style>\n");
    html.push_str("</head>\n<body>\n");
    html.push_str(&format!("<h1>Release hardening gate: {verdict}</h1>\n"));
    html.push_str(&format!("<p>Package: <code>{}</code></p>\n", esc(&report.package)));

    html.push_str("<h2>Files blocking the release</h2>\n");
    let failed = report.failed_files();
    if failed.is_empty() {
        html.push_str("<p>None.</p>\n");
    } else {
        html.push_str("<ul>\n");
        for target in failed {
            html.push_str(&format!(
                "<li><code>{}</code> ({})</li>\n",
                esc(&target.path),
                target.kind.as_str()
            ));
        }
        html.push_str("</ul>\n");
    }

    html.push_str("<h2>Targets</h2>\n");
    html.push_str("<table>\n<tr><th>File</th><th>Kind</th><th>SHA-256</th>");
    html.push_str("<th>PIE</th><th>NX</th><th>RELRO</th><th>BIND_NOW</th><th>Symbols</th><th>Verdict</th></tr>\n");
    for target in &report.targets {
        html.push_str("<tr>");
        html.push_str(&format!("<td><code>{}</code></td>", esc(&target.path)));
        html.push_str(&format!("<td>{}</td>", target.kind.as_str()));
        html.push_str(&format!("<td><code>{}</code></td>", &target.sha256));
        for check in &target.checks {
            html.push_str(&format!(
                "<td class=\"{}\" title=\"{}\">{}</td>",
                check.status.as_str(),
                esc(&check.detail),
                check.status
            ));
        }
        let target_verdict = if target.passes() { "pass" } else { "fail" };
        html.push_str(&format!(
            "<td class=\"{target_verdict}\">{target_verdict}</td>"
        ));
        html.push_str("</tr>\n");
    }
    html.push_str("</table>\n</body>\n</html>\n");
    html
}

fn esc(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
