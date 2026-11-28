mod classify;
mod elfutil;
mod error;
mod exceptions;
mod inventory;
mod manifest;
mod report;
mod time;

use std::path::PathBuf;
use std::process::ExitCode;

use error::{AppError, ErrorCode};

const USAGE: &str = "repro-compare — reproducible build comparison

USAGE:
  repro-compare compare --left <dir> --right <dir> [options]

OPTIONS:
  --exceptions <file>  exceptions JSON (default: <repo>/fixtures/exceptions.json if present)
  --out <dir>          report output directory (default: report)
  --now <rfc3339>      override current time (deterministic testing)

EXIT CODES:
  0  comparison completed, every difference is covered by an active exception
  1  comparison completed, uncovered differences remain
  2  operational error (stable error code printed to stderr)
";

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<u8, AppError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print!("{USAGE}");
        return Ok(0);
    }
    if args.first().map(String::as_str) != Some("compare") {
        eprint!("{USAGE}");
        return Err(AppError::new(
            ErrorCode::InvalidArgs,
            "expected subcommand `compare`",
        ));
    }
    let opts = parse_opts(&args[1..])?;
    let left_dir = require_opt(&opts, "--left")?;
    let right_dir = require_opt(&opts, "--right")?;
    let out_dir = opts
        .get("--out")
        .cloned()
        .unwrap_or_else(|| "report".to_string());
    let now = match opts.get("--now") {
        Some(raw) => time::parse_rfc3339(raw).ok_or_else(|| {
            AppError::new(
                ErrorCode::InvalidArgs,
                format!("--now is not a valid RFC 3339 timestamp: {raw:?}"),
            )
        })?,
        None => time::now_epoch_secs(),
    };

    let left = inventory::collect(std::path::Path::new(&left_dir))?;
    let right = inventory::collect(std::path::Path::new(&right_dir))?;

    let exceptions_path = opts.get("--exceptions").cloned().or_else(|| {
        let default = PathBuf::from("fixtures/exceptions.json");
        default.exists().then(|| default.display().to_string())
    });
    let (active, expired) = match exceptions_path {
        Some(p) => {
            let loaded = exceptions::load(std::path::Path::new(&p), now)?;
            (loaded.active, loaded.expired)
        }
        None => (Vec::new(), Vec::new()),
    };

    let mut diffs = classify::compare(&left, &right);
    for d in &mut diffs {
        d.exception = exceptions::find_match(&active, d.category, &d.path);
    }

    let data = report::ReportData {
        left: &left,
        right: &right,
        diffs: &diffs,
        active_exceptions: &active,
        expired_exceptions: &expired,
        generated_at: now,
    };
    report::write_reports(std::path::Path::new(&out_dir), &data)?;

    let uncovered = report::uncovered_unexplained(&diffs);
    println!(
        "compared {} vs {} files: {} difference(s), {} uncovered -> {}/comparison.json",
        left.files.len(),
        right.files.len(),
        diffs.len(),
        uncovered,
        out_dir
    );
    Ok(if uncovered == 0 { 0 } else { 1 })
}

fn parse_opts(args: &[String]) -> Result<std::collections::BTreeMap<String, String>, AppError> {
    let mut opts = std::collections::BTreeMap::new();
    let mut i = 0;
    while i < args.len() {
        let key = &args[i];
        if !key.starts_with("--") {
            return Err(AppError::new(
                ErrorCode::InvalidArgs,
                format!("unexpected positional argument: {key}"),
            ));
        }
        let value = args.get(i + 1).ok_or_else(|| {
            AppError::new(ErrorCode::InvalidArgs, format!("missing value for {key}"))
        })?;
        opts.insert(key.clone(), value.clone());
        i += 2;
    }
    Ok(opts)
}

fn require_opt(
    opts: &std::collections::BTreeMap<String, String>,
    key: &str,
) -> Result<String, AppError> {
    opts.get(key).cloned().ok_or_else(|| {
        AppError::new(ErrorCode::InvalidArgs, format!("missing required option {key}"))
    })
}
