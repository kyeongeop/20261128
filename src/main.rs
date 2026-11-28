//! `qart`：制品隔离与恢复命令行。
//!
//! 输出统一为单行 JSON；失败时输出 `{"ok":false,"code":...,"message":...}`，
//! 退出码非 0，错误码与库层保持一致。

use std::path::PathBuf;
use std::process::ExitCode;

use serde_json::json;

use artifact_quarantine::error::Error;
use artifact_quarantine::{
    ArtifactStore, QuarantineInput, RecoveryDecisionInput, RecoveryRequestInput,
};

fn print_ok(value: serde_json::Value) -> ExitCode {
    println!("{}", json!({ "ok": true, "result": value }));
    ExitCode::SUCCESS
}

fn print_err(err: &Error) -> ExitCode {
    println!(
        "{}",
        json!({ "ok": false, "code": err.code(), "message": err.message() })
    );
    ExitCode::from(2)
}

fn usage() -> String {
    [
        "用法: qart --store <目录> <子命令> [参数]",
        "子命令:",
        "  init --channels stable,beta,canary",
        "  channels",
        "  catalog",
        "  quarantine --artifact app --version 1.1.0 --operator alice --reason <原因>",
        "  quarantine-list",
        "  publish --channel beta --artifact app --version 1.0.0 --operator alice",
        "  recover-request --version app@1.1.0 --channel stable --requester alice --reason <原因>",
        "  recover-decide --request <id> --confirmer bob --approve|--reject --note <备注>",
        "  recover-list",
    ]
    .join("\n")
}

struct Parsed {
    store: PathBuf,
    command: String,
    flags: std::collections::HashMap<String, String>,
    bool_flags: Vec<String>,
}

fn parse_args(args: &[String]) -> Result<Parsed, String> {
    let mut store: Option<PathBuf> = None;
    let mut command: Option<String> = None;
    let mut flags = std::collections::HashMap::new();
    let mut bool_flags = Vec::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--store" => {
                store = Some(PathBuf::from(iter.next().ok_or("缺少 --store 的值")?));
            }
            "--approve" | "--reject" => bool_flags.push(arg.trim_start_matches("--").to_owned()),
            other if other.starts_with("--") => {
                let key = other.trim_start_matches("--").to_owned();
                let value = iter
                    .next()
                    .ok_or_else(|| format!("缺少 --{key} 的值"))?
                    .clone();
                flags.insert(key, value);
            }
            other if command.is_none() => command = Some(other.to_owned()),
            other => return Err(format!("未识别的参数: {other}")),
        }
    }
    Ok(Parsed {
        store: store.ok_or("必须提供 --store <目录>")?,
        command: command.ok_or_else(usage)?,
        flags,
        bool_flags,
    })
}

fn flag<'a>(
    flags: &'a std::collections::HashMap<String, String>,
    key: &str,
) -> artifact_quarantine::Result<&'a str> {
    flags
        .get(key)
        .map(String::as_str)
        .ok_or_else(|| Error::new("E1906", format!("缺少必填参数 --{key}")))
}

fn run(parsed: &Parsed) -> artifact_quarantine::Result<serde_json::Value> {
    let Parsed {
        store,
        command,
        flags,
        bool_flags,
    } = parsed;
    match command.as_str() {
        "init" => {
            let channels: Vec<String> = flag(flags, "channels")?
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            let store = ArtifactStore::initialize(store, &channels)?;
            Ok(json!({ "root": store.root(), "channels": channels }))
        }
        "channels" => {
            let store = ArtifactStore::open(store)?;
            Ok(json!({ "channels": store.known_channels()? }))
        }
        "catalog" => {
            let store = ArtifactStore::open(store)?;
            Ok(store.catalog_snapshot()?)
        }
        "quarantine" => {
            let store = ArtifactStore::open(store)?;
            let record = store.quarantine(&QuarantineInput {
                artifact: flag(flags, "artifact")?.to_owned(),
                version: flag(flags, "version")?.to_owned(),
                reason: flag(flags, "reason")?.to_owned(),
                operator: flag(flags, "operator")?.to_owned(),
            })?;
            Ok(record.to_value())
        }
        "quarantine-list" => {
            let store = ArtifactStore::open(store)?;
            let records = store
                .list_quarantine()?
                .iter()
                .map(|r| r.to_value())
                .collect::<Vec<_>>();
            Ok(json!({ "quarantine": records }))
        }
        "publish" => {
            let store = ArtifactStore::open(store)?;
            let entry = store.publish(
                flag(flags, "channel")?,
                flag(flags, "artifact")?,
                flag(flags, "version")?,
                flag(flags, "operator")?,
            )?;
            Ok(entry)
        }
        "recover-request" => {
            let store = ArtifactStore::open(store)?;
            let request = store.request_recovery(&RecoveryRequestInput {
                version_id: flag(flags, "version")?.to_owned(),
                target_channel: flag(flags, "channel")?.to_owned(),
                requester: flag(flags, "requester")?.to_owned(),
                reason: flag(flags, "reason")?.to_owned(),
            })?;
            Ok(request.to_value())
        }
        "recover-decide" => {
            let store = ArtifactStore::open(store)?;
            let approved = if bool_flags.contains(&"approve".to_owned()) {
                true
            } else if bool_flags.contains(&"reject".to_owned()) {
                false
            } else {
                return Err(Error::new("E1906", "必须指定 --approve 或 --reject"));
            };
            let (decision, entry) = store.decide_recovery(&RecoveryDecisionInput {
                request_id: flag(flags, "request")?.to_owned(),
                confirmer: flag(flags, "confirmer")?.to_owned(),
                approved,
                note: flags.get("note").cloned().unwrap_or_default(),
            })?;
            Ok(json!({ "decision": decision.to_value(), "restoredEntry": entry }))
        }
        "recover-list" => {
            let store = ArtifactStore::open(store)?;
            let cases = store
                .list_recovery_cases()?
                .iter()
                .map(|case| {
                    json!({
                        "request": case.request.to_value(),
                        "decision": case.decision.as_ref().map(|d| d.to_value()),
                    })
                })
                .collect::<Vec<_>>();
            Ok(json!({ "recovery": cases }))
        }
        other => Err(Error::new("E1906", format!("未知子命令: {other}"))),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let parsed = match parse_args(&args) {
        Ok(parsed) => parsed,
        Err(message) => {
            return print_err(&Error::new("E1906", format!("{message}\n{}", usage())));
        }
    };
    match run(&parsed) {
        Ok(value) => print_ok(value),
        Err(err) => print_err(&err),
    }
}
