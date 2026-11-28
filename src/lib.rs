//! Multi-target hardening gate for the release artifact platform.
//!
//! Release packages contain executables, shared libraries and static
//! libraries. The gate classifies every target and checks PIE, NX, RELRO,
//! BIND_NOW and symbol evidence per target type. Properties that cannot be
//! confirmed are reported as `unknown` and never count as a pass. If any
//! required target falls short, the release is blocked and the offending
//! files are listed in the report page.

pub mod gate;
pub mod inspect;
pub mod model;
pub mod report;

/// Stable process exit codes. These are part of the platform contract and
/// must not change.
pub mod exit_code {
    /// All required targets meet the hardening bar.
    pub const PASS: i32 = 0;
    /// At least one required target failed the gate.
    pub const GATE_FAILED: i32 = 10;
    /// Invalid command line usage.
    pub const USAGE: i32 = 20;
    /// Package could not be read or a target could not be parsed.
    pub const IO_ERROR: i32 = 30;
    /// A report file could not be written.
    pub const REPORT_ERROR: i32 = 40;
}
