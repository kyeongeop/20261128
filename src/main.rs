use std::env;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use release_provenance::release::load_release;
use release_provenance::render::{report_json, write_report};
use release_provenance::verify::{VerifyOptions, verify};
use release_provenance::{MaterialInput, ReleaseSpec};

const USAGE: &str = "usage:
  release-provenance verify [release.json] [--output DIR] [--print json]
  release-provenance verify --artifact FILE --provenance FILE --builder ID [--material URI=PATH]...

options:
  --release FILE              release descriptor (default fixtures/releases/valid.json)
  --artifact FILE             artifact to hash and inspect
  --provenance FILE           local provenance JSON
  --builder ID                expected trusted builder
  --trusted-builder ID[,ID]   trusted builder allow-list (default: expected builder)
  --material URI=PATH         local material content for digest comparison
  --require-material-content  unknown local material content becomes manual review
  --package NAME              package name for direct mode (default local)
  --version VERSION           version for direct mode (default 0.0.0)
  --output DIR                report directory (default report)
  --print json                also print the JSON report to stdout
  -h, --help                  show this help

exit codes: 0 verified, 1 failed, 3 manual review, 2 usage or IO error";

#[derive(Debug, Default)]
struct Args {
    release: Option<PathBuf>,
    artifact: Option<PathBuf>,
    provenance: Option<PathBuf>,
    builder: Option<String>,
    trusted_builders: Vec<String>,
    materials: Vec<MaterialInput>,
    require_material_content: bool,
    package: Option<String>,
    version: Option<String>,
    output: Option<PathBuf>,
    print_json: bool,
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<ExitCode, String> {
    let args = parse_args()?;
    let spec = build_spec(&args)?;
    let trusted = if args.trusted_builders.is_empty() {
        vec![spec.builder.clone()]
    } else {
        args.trusted_builders.clone()
    };
    let options = VerifyOptions::default()
        .trusted_builders(trusted)
        .require_material_content(args.require_material_content);
    let report = verify(&spec, &options);
    let output = args
        .output
        .clone()
        .unwrap_or_else(|| PathBuf::from("report"));
    let paths = write_report(&report, &output).map_err(|err| err.to_string())?;
    if args.print_json {
        println!("{}", report_json(&report));
    } else {
        println!(
            "{} {}: {}",
            report.package,
            report.version,
            report.status.as_str()
        );
        println!("JSON: {}", paths.json.display());
        println!("HTML: {}", paths.html.display());
    }
    Ok(ExitCode::from(report.status.exit_code()))
}

fn build_spec(args: &Args) -> Result<ReleaseSpec, String> {
    let direct = args.artifact.is_some() || args.provenance.is_some() || args.builder.is_some();
    if direct {
        let artifact = args
            .artifact
            .clone()
            .ok_or_else(|| "--artifact is required in direct mode".to_owned())?;
        let provenance = args
            .provenance
            .clone()
            .ok_or_else(|| "--provenance is required in direct mode".to_owned())?;
        let builder = args
            .builder
            .clone()
            .ok_or_else(|| "--builder is required in direct mode".to_owned())?;
        return Ok(ReleaseSpec {
            package: args.package.clone().unwrap_or_else(|| "local".to_owned()),
            version: args.version.clone().unwrap_or_else(|| "0.0.0".to_owned()),
            builder,
            artifact,
            provenance,
            materials: args.materials.clone(),
        });
    }
    let path = args
        .release
        .clone()
        .unwrap_or_else(|| PathBuf::from("fixtures/releases/valid.json"));
    load_release(&path)
        .map(|source| source.spec)
        .map_err(|err| err.to_string())
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args::default();
    let mut raw: Vec<String> = env::args().skip(1).collect();
    if raw.first().is_some_and(|arg| arg == "verify") {
        raw.remove(0);
    }
    let mut index = 0;
    while index < raw.len() {
        let arg = raw[index].as_str();
        match arg {
            "-h" | "--help" => {
                println!("{USAGE}");
                std::process::exit(0);
            }
            "--release" => args.release = Some(PathBuf::from(value(&raw, &mut index, arg)?)),
            "--artifact" => args.artifact = Some(PathBuf::from(value(&raw, &mut index, arg)?)),
            "--provenance" => {
                args.provenance = Some(PathBuf::from(value(&raw, &mut index, arg)?));
            }
            "--builder" => args.builder = Some(value(&raw, &mut index, arg)?),
            "--trusted-builder" => {
                let value = value(&raw, &mut index, arg)?;
                args.trusted_builders.extend(
                    value
                        .split(',')
                        .map(str::trim)
                        .filter(|item| !item.is_empty())
                        .map(str::to_owned),
                );
            }
            "--material" => {
                let value = value(&raw, &mut index, arg)?;
                args.materials.push(parse_material(&value)?);
            }
            "--require-material-content" => args.require_material_content = true,
            "--package" => args.package = Some(value(&raw, &mut index, arg)?),
            "--version" => args.version = Some(value(&raw, &mut index, arg)?),
            "--output" | "--out" => {
                args.output = Some(PathBuf::from(value(&raw, &mut index, arg)?));
            }
            "--print" => {
                let value = value(&raw, &mut index, arg)?;
                if value != "json" {
                    return Err(format!("unsupported --print value `{value}`"));
                }
                args.print_json = true;
            }
            other if other.starts_with("--") => {
                return Err(format!("unknown option `{other}`\n{USAGE}"));
            }
            other => {
                if args.release.replace(PathBuf::from(other)).is_some() {
                    return Err(format!("multiple release descriptors supplied\n{USAGE}"));
                }
            }
        }
        index += 1;
    }
    Ok(args)
}

fn value(raw: &[String], index: &mut usize, option: &str) -> Result<String, String> {
    *index += 1;
    raw.get(*index)
        .cloned()
        .ok_or_else(|| format!("missing value for {option}"))
}

fn parse_material(value: &str) -> Result<MaterialInput, String> {
    let (uri, path) = match value.split_once('=') {
        Some((uri, path)) if !uri.trim().is_empty() && !path.trim().is_empty() => {
            (uri.trim().to_owned(), PathBuf::from(path.trim()))
        }
        Some(_) => return Err("--material expects URI=PATH".to_owned()),
        None => {
            let path = Path::new(value);
            let uri = path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .ok_or_else(|| "--material path must have a file name".to_owned())?;
            (uri, path.to_path_buf())
        }
    };
    Ok(MaterialInput { uri, path })
}
