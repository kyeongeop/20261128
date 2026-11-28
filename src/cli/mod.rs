//! 命令行入口：`graph` 子命令生成影响图并可导出回滚清单。

use std::path::PathBuf;
use std::process::ExitCode;

use rollback_impact::error::ImpactError;
use rollback_impact::export::{overall_disposition, render, write_checklist, ExportFormat};
use rollback_impact::graph::{build_graph, require_rollback_candidate, GraphRequest};

const HELP: &str = "\
发布回滚影响图

用法:
  rollback-impact graph --fixture <夹具目录> --product <产品> --version <版本>
                        [--format json|markdown] [--output <清单文件>] [--at <时间戳>]
  rollback-impact --help

选项:
  --fixture   仓库内夹具目录（只读）
  --product   回滚目标产品
  --version   回滚目标版本
  --format    清单格式: json（默认）或 markdown
  --output    清单导出路径；缺省只打印到标准输出
  --at        覆盖生成时间（测试用，RFC3339 字符串）
  --require-candidate  无可用历史版本时以 E1008 失败
";

struct GraphArgs {
    fixture: PathBuf,
    product: String,
    version: String,
    format: ExportFormat,
    output: Option<PathBuf>,
    at: Option<String>,
    require_candidate: bool,
}

/// 进程入口，返回退出码以便 `main` 极简转发。
pub fn run(argv: Vec<String>, now: String) -> ExitCode {
    let Some(first) = argv.first() else {
        eprintln!("{HELP}");
        return ExitCode::from(2);
    };
    if first == "--help" || first == "-h" || first == "help" {
        print!("{HELP}");
        return ExitCode::SUCCESS;
    }
    if first != "graph" {
        return fail(ImpactError::FixtureInvalid(format!(
            "未知子命令 {first}，支持的子命令: graph"
        )));
    }

    let parsed = match parse_graph_args(&argv[1..]) {
        Ok(args) => args,
        Err(err) => return fail(err),
    };

    let generated_at = parsed.at.clone().unwrap_or(now);
    let request = GraphRequest {
        fixture_dir: &parsed.fixture,
        product: &parsed.product,
        version: &parsed.version,
        generated_at: &generated_at,
    };

    let graph = match build_graph(&request) {
        Ok(graph) => graph,
        Err(err) => return fail(err),
    };
    if parsed.require_candidate {
        if let Err(err) = require_rollback_candidate(&graph) {
            return fail(err);
        }
    }

    let rendered = render(&graph, parsed.format);
    if let Some(output) = &parsed.output {
        if let Err(err) = write_checklist(output, &graph, parsed.format) {
            return fail(err);
        }
        eprintln!(
            "回滚清单已导出: {}（格式 {}）",
            output.display(),
            parsed.format.as_str()
        );
    }
    println!("{rendered}");

    let overall = overall_disposition(&graph);
    eprintln!(
        "结论: {}（立即 {} / 人工协调 {}）",
        overall.as_str(),
        graph.immediate_count,
        graph.manual_count
    );
    ExitCode::SUCCESS
}

fn parse_graph_args(args: &[String]) -> Result<GraphArgs, ImpactError> {
    let mut fixture: Option<PathBuf> = None;
    let mut product: Option<String> = None;
    let mut version: Option<String> = None;
    let mut format = ExportFormat::Json;
    let mut output: Option<PathBuf> = None;
    let mut at: Option<String> = None;
    let mut require_candidate = false;

    let mut index = 0;
    while index < args.len() {
        let flag = args[index].as_str();
        let value = || -> Result<String, ImpactError> {
            args.get(index + 1)
                .cloned()
                .ok_or_else(|| ImpactError::FixtureInvalid(format!("参数 {flag} 缺少取值")))
        };
        match flag {
            "--fixture" => fixture = Some(PathBuf::from(value()?)),
            "--product" => product = Some(value()?),
            "--version" => version = Some(value()?),
            "--output" => output = Some(PathBuf::from(value()?)),
            "--at" => at = Some(value()?),
            "--require-candidate" => {
                require_candidate = true;
                index += 1;
                continue;
            }
            "--format" => {
                let raw = value()?;
                format = ExportFormat::parse(&raw).ok_or_else(|| {
                    ImpactError::FixtureInvalid(format!("不支持的导出格式: {raw}"))
                })?;
            }
            other => return Err(ImpactError::FixtureInvalid(format!("未知参数 {other}"))),
        }
        index += 2;
    }

    let fixture =
        fixture.ok_or_else(|| ImpactError::FixtureInvalid("缺少必填参数 --fixture".to_string()))?;
    let product =
        product.ok_or_else(|| ImpactError::FixtureInvalid("缺少必填参数 --product".to_string()))?;
    let version =
        version.ok_or_else(|| ImpactError::FixtureInvalid("缺少必填参数 --version".to_string()))?;

    Ok(GraphArgs {
        fixture,
        product,
        version,
        format,
        output,
        at,
        require_candidate,
    })
}

fn fail(err: ImpactError) -> ExitCode {
    eprintln!(
        "{}",
        serde_json::json!({
            "error_code": err.code(),
            "message": err.message(),
        })
    );
    ExitCode::from(err.exit_code() as u8)
}
