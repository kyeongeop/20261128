use std::path::Path;
use std::process::ExitCode;

use release_gate::exit_code;
use release_gate::gate::scan_package;
use release_gate::report;

const USAGE_TEXT: &str = "\
release-gate - multi-target hardening gate for release packages

USAGE:
    release-gate check <package-dir> [--json <path>] [--html <path>]

Checks every executable, shared library and static library in the package
for PIE, NX, RELRO, BIND_NOW and symbol evidence. Unconfirmable properties
are reported as \"unknown\" and block the release.

EXIT CODES (stable):
    0   all required targets pass
    10  gate failed; blocking files are listed in the report
    20  usage error
    30  package unreadable or target unparsable
    40  report could not be written
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = run(&args);
    ExitCode::from(code as u8)
}

fn run(args: &[String]) -> i32 {
    let Some(command) = args.first() else {
        eprint!("{USAGE_TEXT}");
        return exit_code::USAGE;
    };
    match command.as_str() {
        "check" => check(&args[1..]),
        "-h" | "--help" | "help" => {
            print!("{USAGE_TEXT}");
            exit_code::PASS
        }
        other => {
            eprintln!("error: unknown command `{other}`\n");
            eprint!("{USAGE_TEXT}");
            exit_code::USAGE
        }
    }
}

fn check(args: &[String]) -> i32 {
    let mut package: Option<&str> = None;
    let mut json_path: Option<&str> = None;
    let mut html_path: Option<&str> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--json" => json_path = iter.next().map(String::as_str),
            "--html" => html_path = iter.next().map(String::as_str),
            flag if flag.starts_with('-') => {
                eprintln!("error: unknown option `{flag}`");
                return exit_code::USAGE;
            }
            positional => {
                if package.replace(positional).is_some() {
                    eprintln!("error: multiple package directories given");
                    return exit_code::USAGE;
                }
            }
        }
    }
    let Some(package) = package else {
        eprintln!("error: missing package directory");
        return exit_code::USAGE;
    };

    let report = match scan_package(Path::new(package)) {
        Ok(report) => report,
        Err(err) => {
            eprintln!("error: cannot scan package `{package}`: {err}");
            return exit_code::IO_ERROR;
        }
    };

    if let Some(path) = json_path {
        if let Err(code) = write_report(path, report::to_json(&report).to_string()) {
            return code;
        }
    }
    if let Some(path) = html_path {
        if let Err(code) = write_report(path, report::to_html(&report)) {
            return code;
        }
    }

    print_summary(&report);
    if report.passes() {
        exit_code::PASS
    } else {
        exit_code::GATE_FAILED
    }
}

fn write_report(path: &str, contents: String) -> Result<(), i32> {
    std::fs::write(path, contents).map_err(|err| {
        eprintln!("error: cannot write report `{path}`: {err}");
        exit_code::REPORT_ERROR
    })
}

fn print_summary(report: &release_gate::model::GateReport) {
    for target in &report.targets {
        let verdict = if target.passes() { "pass" } else { "FAIL" };
        println!("{verdict}\t{}\t{}", target.kind.as_str(), target.path);
        for check in &target.checks {
            println!(
                "  {}\t{}\t{}",
                check.id.as_str(),
                check.status,
                check.detail
            );
        }
    }
    let failed = report.failed_files();
    if failed.is_empty() {
        println!("gate: PASS ({} targets)", report.targets.len());
    } else {
        println!("gate: FAIL, blocking files:");
        for target in failed {
            println!("  {}", target.path);
        }
    }
}
