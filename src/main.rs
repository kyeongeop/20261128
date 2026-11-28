use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use release_sbom::{DirUploader, ReleaseRequest, ReleaseRunner, SBOM_FILE_NAME};

const USAGE: &str =
    "usage: release-sbom <request.json> [--artifact-root DIR] [--stage-dir DIR] [--upload-dir DIR]";

struct CliArgs {
    request_path: PathBuf,
    artifact_root: PathBuf,
    stage_dir: PathBuf,
    upload_dir: PathBuf,
}

fn parse_args() -> Result<CliArgs, String> {
    let mut positional: Vec<PathBuf> = Vec::new();
    let mut artifact_root: Option<PathBuf> = None;
    let mut stage_dir: Option<PathBuf> = None;
    let mut upload_dir: Option<PathBuf> = None;
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--artifact-root" => {
                artifact_root =
                    Some(PathBuf::from(args.next().ok_or_else(|| {
                        "missing value for --artifact-root".to_owned()
                    })?));
            }
            "--stage-dir" => {
                stage_dir = Some(PathBuf::from(
                    args.next()
                        .ok_or_else(|| "missing value for --stage-dir".to_owned())?,
                ));
            }
            "--upload-dir" => {
                upload_dir =
                    Some(PathBuf::from(args.next().ok_or_else(|| {
                        "missing value for --upload-dir".to_owned()
                    })?));
            }
            "--help" | "-h" => {
                println!("{USAGE}");
                std::process::exit(0);
            }
            other if other.starts_with("--") => return Err(format!("unknown flag `{other}`")),
            other => positional.push(PathBuf::from(other)),
        }
    }
    if positional.len() != 1 {
        return Err(USAGE.to_owned());
    }
    let request_path = positional.remove(0);
    let base_dir = request_path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    Ok(CliArgs {
        artifact_root: artifact_root.unwrap_or_else(|| base_dir.clone()),
        stage_dir: stage_dir.unwrap_or_else(|| base_dir.join("stage")),
        upload_dir: upload_dir.unwrap_or_else(|| base_dir.join("upload")),
        request_path,
    })
}

fn run() -> Result<(), String> {
    let args = parse_args()?;
    let bytes = std::fs::read(&args.request_path).map_err(|err| {
        format!(
            "cannot read request `{}`: {err}",
            args.request_path.display()
        )
    })?;
    let request = ReleaseRequest::parse_json(&bytes).map_err(|err| err.to_string())?;
    let uploader = DirUploader::new(args.upload_dir);
    let mut runner = ReleaseRunner::new(args.artifact_root, args.stage_dir);
    runner
        .run(&request, &uploader)
        .map(|path| {
            println!(
                "SBOM ready: {}",
                path.with_file_name(SBOM_FILE_NAME).display()
            )
        })
        .map_err(|err| err.to_string())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}
