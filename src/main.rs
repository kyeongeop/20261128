use std::path::PathBuf;
use std::process::ExitCode;

use rpath_risk::config::PolicyConfig;
use rpath_risk::error::{ErrorCode, PanelError};
use rpath_risk::report;

const USAGE: &str = "rpath-risk - dynamic library path risk panel

USAGE:
    rpath-risk scan --root <DIR> [--config <FILE>] [--output <FILE>]

EXIT CODES:
    0   scan completed, no risks found
    1   scan completed, risks found
    2   operational error (DLE-IO / DLE-PARSE / DLE-CONFIG)
    64  usage error (DLE-USAGE)
";

struct Args {
    root: PathBuf,
    config: Option<PathBuf>,
    output: Option<PathBuf>,
}

fn parse_args(argv: &[String]) -> Result<Args, PanelError> {
    let usage_err = |msg: &str| PanelError::new(ErrorCode::Usage, msg.to_string());
    let mut iter = argv.iter();
    match iter.next().map(String::as_str) {
        Some("scan") => {}
        _ => return Err(usage_err("expected subcommand `scan`")),
    }
    let mut root = None;
    let mut config = None;
    let mut output = None;
    while let Some(flag) = iter.next() {
        let mut take = || iter.next().map(PathBuf::from);
        match flag.as_str() {
            "--root" => root = take(),
            "--config" => config = take(),
            "--output" => output = take(),
            other => return Err(usage_err(&format!("unknown flag {other}"))),
        }
    }
    let root = root.ok_or_else(|| usage_err("missing --root <DIR>"))?;
    Ok(Args {
        root,
        config,
        output,
    })
}

fn run() -> Result<i32, PanelError> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.iter().any(|a| a == "--help" || a == "-h") {
        print!("{USAGE}");
        return Ok(0);
    }
    let args = parse_args(&argv)?;
    let config = match &args.config {
        Some(path) => PolicyConfig::load(path)?,
        None => PolicyConfig::default(),
    };
    let report = report::build(&args.root, &config)?;
    let json = serde_json::to_string_pretty(&report)
        .map_err(|err| PanelError::new(ErrorCode::Io, err.to_string()))?;
    match &args.output {
        Some(path) => std::fs::write(path, format!("{json}\n"))?,
        None => println!("{json}"),
    }
    Ok(if report.summary.risks > 0 { 1 } else { 0 })
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code as u8),
        Err(err) => {
            eprintln!("{err}");
            if err.code == ErrorCode::Usage {
                eprint!("{USAGE}");
            }
            ExitCode::from(err.code.exit_code() as u8)
        }
    }
}
