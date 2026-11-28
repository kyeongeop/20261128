//! CLI entry point for build target attribution.

use std::path::PathBuf;
use std::process::ExitCode;

use build_attribution::error::ErrorCode;
use build_attribution::inspect::inspect_bytes;
use build_attribution::model::{resolve_output_under_root, resolve_under_root};
use build_attribution::{DEFAULT_MANIFEST, DEFAULT_REPORT, attribute};
use serde_json::Value;

struct Args {
    root: PathBuf,
    manifest: String,
    report: String,
    output: Option<PathBuf>,
}

impl Default for Args {
    fn default() -> Self {
        Args {
            root: PathBuf::from("."),
            manifest: DEFAULT_MANIFEST.to_owned(),
            report: DEFAULT_REPORT.to_owned(),
            output: None,
        }
    }
}

fn print_usage() {
    eprintln!(
        "build-attribution - map security findings to build targets\n\n\
         USAGE:\n    \
         build-attribution attribute [--root DIR] [--manifest REL] [--report REL] [--output FILE]\n    \
         build-attribution inspect --root DIR --artifact REL\n\n\
         DEFAULTS:\n    \
         --root .  --manifest {DEFAULT_MANIFEST}  --report {DEFAULT_REPORT}\n"
    );
}

fn fatal(code: ErrorCode, message: impl Into<String>) -> ExitCode {
    let message = message.into();
    let mut error = serde_json::Map::new();
    error.insert("code".to_owned(), Value::String(code.code().to_owned()));
    error.insert("message".to_owned(), Value::String(message));
    let mut envelope = serde_json::Map::new();
    envelope.insert("error".to_owned(), Value::Object(error));
    eprintln!("{}", Value::Object(envelope));
    ExitCode::from(2)
}

fn parse_attr_args(tokens: &[String]) -> Result<Args, String> {
    let mut args = Args::default();
    let mut index = 0;
    while index < tokens.len() {
        let (flag, next) = (tokens[index].as_str(), tokens.get(index + 1));
        let value = next
            .cloned()
            .ok_or_else(|| format!("flag `{flag}` requires a value"))?;
        match flag {
            "--root" => args.root = PathBuf::from(value),
            "--manifest" => args.manifest = value,
            "--report" => args.report = value,
            "--output" => args.output = Some(PathBuf::from(value)),
            other => return Err(format!("unknown flag `{other}`")),
        }
        index += 2;
    }
    Ok(args)
}

fn run_attribute(tokens: &[String]) -> ExitCode {
    let args = match parse_attr_args(tokens) {
        Ok(args) => args,
        Err(message) => return fatal(ErrorCode::InvalidArgument, message),
    };
    let report = match attribute(&args.root, &args.manifest, &args.report) {
        Ok(report) => report,
        Err(error) => return fatal(error.code, error.message),
    };
    let rendered = serde_json::to_string_pretty(&report).expect("report always serializes");
    match &args.output {
        Some(output) => {
            let safe_output = match resolve_output_under_root(&args.root, output) {
                Ok(path) => path,
                Err(error) => return fatal(error.code, error.message),
            };
            if let Err(err) = std::fs::write(&safe_output, format!("{rendered}\n")) {
                return fatal(
                    ErrorCode::FileNotFound,
                    format!("{}: {err}", output.display()),
                );
            }
            eprintln!("attribution report written to {}", safe_output.display());
        }
        None => println!("{rendered}"),
    }
    ExitCode::SUCCESS
}

fn run_inspect(tokens: &[String]) -> ExitCode {
    let mut root = PathBuf::from(".");
    let mut artifact: Option<String> = None;
    let mut index = 0;
    while index < tokens.len() {
        let flag = tokens[index].as_str();
        let Some(value) = tokens.get(index + 1).cloned() else {
            return fatal(
                ErrorCode::InvalidArgument,
                format!("flag `{flag}` requires a value"),
            );
        };
        match flag {
            "--root" => root = PathBuf::from(value),
            "--artifact" => artifact = Some(value),
            other => {
                return fatal(
                    ErrorCode::InvalidArgument,
                    format!("unknown flag `{other}`"),
                );
            }
        }
        index += 2;
    }
    let Some(artifact) = artifact else {
        return fatal(
            ErrorCode::InvalidArgument,
            "inspect requires `--artifact REL`",
        );
    };
    let path = match resolve_under_root(&root, &artifact) {
        Ok(path) => path,
        Err(error) => return fatal(error.code, error.message),
    };
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(_) => {
            return fatal(
                ErrorCode::FileNotFound,
                format!("cannot read fixture: {artifact}"),
            );
        }
    };
    let info = match inspect_bytes(&bytes, &artifact) {
        Ok(info) => info,
        Err(error) => return fatal(error.code, error.message),
    };
    let value = serde_json::json!({
        "artifact": artifact,
        "sha256": info.sha256,
        "build_id": info.build_id,
        "format": info.format,
        "architecture": info.architecture,
        "embedded_sources": info.embedded_sources,
    });
    println!("{}", serde_json::to_string_pretty(&value).unwrap());
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let tokens: Vec<String> = std::env::args().skip(1).collect();
    let Some(command) = tokens.first() else {
        print_usage();
        return ExitCode::from(2);
    };
    let rest = &tokens[1..];
    match command.as_str() {
        "attribute" => run_attribute(rest),
        "inspect" => run_inspect(rest),
        "-h" | "--help" | "help" => {
            print_usage();
            ExitCode::SUCCESS
        }
        // Bare invocation keeps the historical default: run attribution.
        "" => run_attribute(rest),
        other => fatal(
            ErrorCode::InvalidArgument,
            format!("unknown subcommand `{other}`"),
        ),
    }
}
