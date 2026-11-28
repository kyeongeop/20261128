//! 回滚清单导出：机器可读 JSON 与团队可读 Markdown。

use std::fs;
use std::path::Path;

use crate::error::{ImpactError, ImpactResult};
use crate::model::{Disposition, ImpactGraph, ImpactNode, RollbackChecklist};

/// 支持的导出格式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    Json,
    Markdown,
}

impl ExportFormat {
    pub fn parse(raw: &str) -> Option<ExportFormat> {
        match raw.to_ascii_lowercase().as_str() {
            "json" => Some(ExportFormat::Json),
            "markdown" | "md" => Some(ExportFormat::Markdown),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            ExportFormat::Json => "json",
            ExportFormat::Markdown => "markdown",
        }
    }
}

/// 渲染清单文本（不落盘），便于测试与标准输出。
pub fn render(graph: &ImpactGraph, format: ExportFormat) -> String {
    match format {
        ExportFormat::Json => {
            let checklist = RollbackChecklist {
                export_format: format.as_str().to_string(),
                graph: graph.clone(),
            };
            serde_json::to_string_pretty(&checklist).expect("ImpactGraph 序列化不会失败")
        }
        ExportFormat::Markdown => render_markdown(graph),
    }
}

/// 写入清单文件。
pub fn write_checklist(
    output: &Path,
    graph: &ImpactGraph,
    format: ExportFormat,
) -> ImpactResult<()> {
    let content = render(graph, format);
    fs::write(output, content).map_err(|err| {
        ImpactError::ExportFailed(format!("回滚清单写入 {} 失败: {err}", output.display()))
    })
}

fn render_markdown(graph: &ImpactGraph) -> String {
    let mut md = String::new();
    md.push_str("# 发布回滚清单\n\n");
    md.push_str(&format!("- 平台: {}\n", graph.platform));
    md.push_str(&format!(
        "- 回滚目标: {}@{}\n",
        graph.target_product, graph.target_version
    ));
    match &graph.rollback_candidate {
        Some(version) => md.push_str(&format!("- 建议回退版本: {version}\n")),
        None => md.push_str("- 建议回退版本: 无可用历史版本（E1008）\n"),
    }
    md.push_str(&format!("- 生成时间: {}\n", graph.generated_at));
    md.push_str(&format!("- 可立即回滚对象数: {}\n", graph.immediate_count));
    md.push_str(&format!("- 需人工协调对象数: {}\n\n", graph.manual_count));

    md.push_str("## 可立即回滚\n\n");
    if graph.immediate.is_empty() {
        md.push_str("无。\n\n");
    } else {
        push_node_table(&mut md, &graph.immediate);
    }

    md.push_str("## 需人工协调\n\n");
    if graph.manual_coordination.is_empty() {
        md.push_str("无。\n\n");
    } else {
        push_node_table(&mut md, &graph.manual_coordination);
    }

    md.push_str("## 制品校验\n\n");
    md.push_str("| 制品 | 格式 | 架构 | 大小(字节) | sha256 |\n");
    md.push_str("| --- | --- | --- | --- | --- |\n");
    for blob in &graph.blobs {
        md.push_str(&format!(
            "| {} | {} | {} | {} | {} |\n",
            blob.artifact_id, blob.file_format, blob.architecture, blob.byte_size, blob.sha256
        ));
    }
    md
}

fn push_node_table(md: &mut String, nodes: &[ImpactNode]) {
    md.push_str("| 类别 | 对象 | 原因 | 依赖深度 |\n");
    md.push_str("| --- | --- | --- | --- |\n");
    for node in nodes {
        md.push_str(&format!(
            "| {} | {} | {} | {} |\n",
            kind_label(node),
            node.display_name,
            node.reason,
            node.depth
        ));
    }
    md.push('\n');
}

fn kind_label(node: &ImpactNode) -> &'static str {
    match node.kind {
        crate::model::ImpactKind::DirectDependency => "直接依赖",
        crate::model::ImpactKind::MirrorReplica => "镜像副本",
        crate::model::ImpactKind::TestEnvironment => "测试环境",
        crate::model::ImpactKind::DownloadedCredential => "已下载凭证",
    }
}

/// 整体回滚结论：存在任何人工协调对象时不能全自动回滚。
pub fn overall_disposition(graph: &ImpactGraph) -> Disposition {
    if graph.manual_count == 0 {
        Disposition::Immediate
    } else {
        Disposition::ManualCoordination
    }
}
