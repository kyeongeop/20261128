//! Data model for the multi-target hardening gate.

use std::fmt;

/// Release artifact target kinds distinguished by the gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetKind {
    /// ELF executable (PIE or non-PIE).
    Executable,
    /// ELF shared object (`ET_DYN` without `PT_INTERP`).
    SharedLibrary,
    /// Unix `ar` archive of relocatable objects (`.a`).
    StaticLibrary,
}

impl TargetKind {
    pub fn as_str(self) -> &'static str {
        match self {
            TargetKind::Executable => "executable",
            TargetKind::SharedLibrary => "shared-library",
            TargetKind::StaticLibrary => "static-library",
        }
    }

    /// Checks that must pass for this target kind to clear the gate.
    pub fn required_checks(self) -> &'static [CheckId] {
        match self {
            TargetKind::Executable => &[
                CheckId::Pie,
                CheckId::Nx,
                CheckId::Relro,
                CheckId::BindNow,
                CheckId::Symbols,
            ],
            TargetKind::SharedLibrary => &[
                CheckId::Nx,
                CheckId::Relro,
                CheckId::BindNow,
                CheckId::Symbols,
            ],
            // Link-time hardening flags do not apply to archives; only the
            // symbol evidence check is meaningful (and required) here.
            TargetKind::StaticLibrary => &[CheckId::Symbols],
        }
    }
}

/// Hardening checks evaluated per target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckId {
    Pie,
    Nx,
    Relro,
    BindNow,
    Symbols,
}

impl CheckId {
    pub fn as_str(self) -> &'static str {
        match self {
            CheckId::Pie => "pie",
            CheckId::Nx => "nx",
            CheckId::Relro => "relro",
            CheckId::BindNow => "bind_now",
            CheckId::Symbols => "symbols",
        }
    }
}

/// Outcome of a single check. `Unknown` is emitted whenever the gate
/// cannot confirm a property; it never counts as a pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    Pass,
    Fail,
    Unknown,
}

impl CheckStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            CheckStatus::Pass => "pass",
            CheckStatus::Fail => "fail",
            CheckStatus::Unknown => "unknown",
        }
    }
}

impl fmt::Display for CheckStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone)]
pub struct CheckResult {
    pub id: CheckId,
    pub status: CheckStatus,
    pub required: bool,
    pub detail: String,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct TargetReport {
    /// Path relative to the scanned package directory.
    pub path: String,
    pub kind: TargetKind,
    pub size: u64,
    pub sha256: String,
    pub checks: Vec<CheckResult>,
}

impl TargetReport {
    /// A target meets the gate only when every required check passes.
    pub fn passes(&self) -> bool {
        self.checks
            .iter()
            .filter(|c| c.required)
            .all(|c| c.status == CheckStatus::Pass)
    }

    pub fn check(&self, id: CheckId) -> Option<&CheckResult> {
        self.checks.iter().find(|c| c.id == id)
    }
}

#[derive(Debug, Clone)]
pub struct GateReport {
    pub package: String,
    pub targets: Vec<TargetReport>,
}

impl GateReport {
    pub fn failed_files(&self) -> Vec<&TargetReport> {
        self.targets.iter().filter(|t| !t.passes()).collect()
    }

    pub fn passes(&self) -> bool {
        self.targets.iter().all(|t| t.passes())
    }
}
