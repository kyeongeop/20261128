use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use archive_check::{check_file, load_previous_report, report::SCHEMA_VERSION, VERSION};

const EXIT_OK: u8 = 0;
const EXIT_FINDINGS: u8 = 1;
const EXIT_USAGE: u8 = 2;

struct CheckArgs {
    archive: PathBuf,
    previous: Option<PathBuf>,
    output: Option<PathBuf>,
}

fn print_usage() {
    eprintln!(
        "archive-check {VERSION} (report schema {SCHEMA_VERSION})\n\
         \n\
         USAGE:\n\
             archive-check check <archive.tar> [--previous <report.json>] [--output <report.json>]\n\
             archive-check --version\n\
         \n\
         EXIT CODES:\n\
             0  检查通过，未发现结构问题\n\
             1  发现结构问题，报告见 stdout 或 --output 文件\n\
             2  参数错误或报告文件无法解析"
    );
}

fn parse_check_args(tail: &[String]) -> Result<CheckArgs, String> {
    let mut archive: Option<PathBuf> = None;
    let mut previous: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut index = 0;
    while index < tail.len() {
        match tail[index].as_str() {
            "--previous" => {
                index += 1;
                previous = Some(PathBuf::from(
                    tail.get(index).ok_or("--previous 缺少文件参数")?,
                ));
            }
            "--output" => {
                index += 1;
                output = Some(PathBuf::from(
                    tail.get(index).ok_or("--output 缺少文件参数")?,
                ));
            }
            value if value.starts_with("--") => {
                return Err(format!("未知参数 {value}"));
            }
            value => {
                if archive.is_some() {
                    return Err("只能指定一个压缩包".to_owned());
                }
                archive = Some(PathBuf::from(value));
            }
        }
        index += 1;
    }
    Ok(CheckArgs {
        archive: archive.ok_or_else(|| "缺少压缩包路径参数".to_owned())?,
        previous,
        output,
    })
}

fn run_check(args: CheckArgs) -> ExitCode {
    let outcome = match check_file(&args.archive) {
        Ok(outcome) => outcome,
        Err(error) => {
            eprintln!("读取压缩包 {} 失败: {error}", args.archive.display());
            return ExitCode::from(EXIT_USAGE);
        }
    };

    let report = match &args.previous {
        Some(previous_path) => match load_previous_report(previous_path) {
            Ok(previous) => outcome.report_with_diff(&previous),
            Err(error) => {
                eprintln!("加载上一版报告 {} 失败: {error}", previous_path.display());
                return ExitCode::from(EXIT_USAGE);
            }
        },
        None => outcome.report(),
    };

    let rendered = serde_json::to_string_pretty(&report).expect("report serialization");
    if let Some(output_path) = &args.output {
        if let Err(error) = std::fs::write(output_path, rendered + "\n") {
            eprintln!("写入报告 {} 失败: {error}", output_path.display());
            return ExitCode::from(EXIT_USAGE);
        }
    } else {
        let stdout = std::io::stdout();
        let mut handle = stdout.lock();
        let _ = writeln!(handle, "{rendered}");
    }

    if outcome.has_findings() {
        ExitCode::from(EXIT_FINDINGS)
    } else {
        ExitCode::from(EXIT_OK)
    }
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if arguments.is_empty()
        || arguments
            .first()
            .is_some_and(|arg| arg == "--help" || arg == "-h")
    {
        print_usage();
        return ExitCode::from(EXIT_USAGE);
    }
    if arguments
        .first()
        .is_some_and(|arg| arg == "--version" || arg == "-V")
    {
        println!("archive-check {VERSION}");
        return ExitCode::from(EXIT_OK);
    }
    if arguments[0] != "check" {
        eprintln!("未知子命令 {}（仅支持 check）", arguments[0]);
        print_usage();
        return ExitCode::from(EXIT_USAGE);
    }
    match parse_check_args(&arguments[1..]) {
        Ok(args) => run_check(args),
        Err(error) => {
            eprintln!("参数错误: {error}");
            print_usage();
            ExitCode::from(EXIT_USAGE)
        }
    }
}
