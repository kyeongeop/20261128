use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use release_signature_admission::{
    AdmissionEngine, Artifact, Result, error::AdmissionError, load_policy_file, load_request_file,
};

const HELP: &str = "\
release-admission check --policies <file> --release <file> --artifact <file>

Evaluates release signatures against configured policies before publishing.
";

#[derive(Debug)]
struct Cli {
    policies: PathBuf,
    release: PathBuf,
    artifact: PathBuf,
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(error) => {
            eprintln!("{}: {}", error.code, error.message);
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<ExitCode> {
    let cli = parse_cli()?;
    let policy_set = load_policy_file(&cli.policies)?;
    let request = load_request_file(&cli.release)?;
    let artifact = Artifact::from_path(&cli.artifact)?;
    let engine = AdmissionEngine::new(policy_set);
    let report = engine.admit(&request, &artifact)?;

    println!("{}", report.to_json_string()?);
    if report.is_allowed() {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(2))
    }
}

fn parse_cli() -> Result<Cli> {
    let mut arguments = env::args().skip(1);
    let command = arguments.next().ok_or_else(|| {
        AdmissionError::new(
            release_signature_admission::codes::INVALID_REQUEST,
            HELP,
        )
    })?;
    if command != "check" {
        return Err(AdmissionError::new(
            release_signature_admission::codes::INVALID_REQUEST,
            format!("unknown command {command}\n\n{HELP}"),
        ));
    }

    let mut policies = None;
    let mut release = None;
    let mut artifact = None;
    while let Some(argument) = arguments.next() {
        let value = arguments.next().ok_or_else(|| {
            AdmissionError::new(
                release_signature_admission::codes::INVALID_REQUEST,
                format!("{argument} requires a path"),
            )
        })?;
        match argument.as_str() {
            "--policies" | "--policy" => policies = Some(PathBuf::from(value)),
            "--release" => release = Some(PathBuf::from(value)),
            "--artifact" => artifact = Some(PathBuf::from(value)),
            _ => {
                return Err(AdmissionError::new(
                    release_signature_admission::codes::INVALID_REQUEST,
                    format!("unknown option {argument}\n\n{HELP}"),
                ));
            }
        }
    }

    Ok(Cli {
        policies: policies.ok_or_else(|| missing("--policies"))?,
        release: release.ok_or_else(|| missing("--release"))?,
        artifact: artifact.ok_or_else(|| missing("--artifact"))?,
    })
}

fn missing(argument: &str) -> AdmissionError {
    AdmissionError::new(
        release_signature_admission::codes::INVALID_REQUEST,
        format!("missing {argument}\n\n{HELP}"),
    )
}
