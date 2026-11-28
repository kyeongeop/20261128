//! Report model shared by the verifier, JSON output, and release page.

use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationStatus {
    Verified,
    ManualReview,
    Failed,
}

impl VerificationStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::ManualReview => "manual_review",
            Self::Failed => "failed",
        }
    }

    pub fn exit_code(self) -> u8 {
        match self {
            Self::Verified => 0,
            Self::Failed => 1,
            Self::ManualReview => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainStatus {
    Passed,
    Failed,
    Pending,
    Info,
}

impl ChainStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::Pending => "pending",
            Self::Info => "info",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    pub code: u32,
    pub message: String,
}

impl Problem {
    pub fn new(code: u32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn label(&self) -> String {
        format!("PV-E{:04}", self.code)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckOutcome {
    pub status: ChainStatus,
    pub summary: String,
    pub problems: Vec<Problem>,
}

impl CheckOutcome {
    pub fn passed(summary: impl Into<String>) -> Self {
        Self {
            status: ChainStatus::Passed,
            summary: summary.into(),
            problems: Vec::new(),
        }
    }

    pub fn failed(summary: impl Into<String>, problems: Vec<Problem>) -> Self {
        Self {
            status: ChainStatus::Failed,
            summary: summary.into(),
            problems,
        }
    }

    pub fn pending(summary: impl Into<String>, problems: Vec<Problem>) -> Self {
        Self {
            status: ChainStatus::Pending,
            summary: summary.into(),
            problems,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainLink {
    pub stage: String,
    pub title: String,
    pub status: ChainStatus,
    pub detail: String,
}

impl ChainLink {
    pub fn new(
        stage: impl Into<String>,
        title: impl Into<String>,
        status: ChainStatus,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            stage: stage.into(),
            title: title.into(),
            status,
            detail: detail.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactEvidence {
    pub path: String,
    pub file_name: String,
    pub size: u64,
    pub sha256: String,
    pub format: String,
    pub architecture: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuilderCheck {
    pub expected: String,
    pub declared: Option<String>,
    pub trusted: bool,
    pub outcome: CheckOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaterialEvidence {
    pub uri: String,
    pub declared_sha256: Option<String>,
    pub local_path: Option<String>,
    pub actual_sha256: Option<String>,
    pub status: ChainStatus,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredMaterial {
    pub uri: String,
    pub sha256: Option<String>,
    pub raw_digest: Option<String>,
    pub digest_valid: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProvenanceFormat {
    Slsa,
    InToto,
    Compact,
    Unknown,
}

impl ProvenanceFormat {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Slsa => "slsa",
            Self::InToto => "in-toto",
            Self::Compact => "compact",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvenanceDocument {
    pub format: ProvenanceFormat,
    pub builder_id: Option<String>,
    pub artifact_sha256: Option<String>,
    pub subject_name: Option<String>,
    pub materials: Vec<DeclaredMaterial>,
    pub missing_fields: Vec<String>,
    pub problems: Vec<Problem>,
}

impl ProvenanceDocument {
    pub fn unknown(problems: Vec<Problem>) -> Self {
        Self {
            format: ProvenanceFormat::Unknown,
            builder_id: None,
            artifact_sha256: None,
            subject_name: None,
            materials: Vec::new(),
            missing_fields: Vec::new(),
            problems,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaterialInput {
    pub uri: String,
    pub path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseSpec {
    pub package: String,
    pub version: String,
    pub builder: String,
    pub artifact: PathBuf,
    pub provenance: PathBuf,
    pub materials: Vec<MaterialInput>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationReport {
    pub schema_version: u32,
    pub package: String,
    pub version: String,
    pub expected_builder: String,
    pub status: VerificationStatus,
    pub artifact: ArtifactEvidence,
    pub provenance_path: String,
    pub provenance_format: String,
    pub artifact_digest: CheckOutcome,
    pub builder: BuilderCheck,
    pub material_digest: CheckOutcome,
    pub materials: Vec<MaterialEvidence>,
    pub chain: Vec<ChainLink>,
    pub problems: Vec<Problem>,
}

impl VerificationReport {
    pub fn problem_code(&self, code: u32) -> bool {
        self.problems.iter().any(|problem| problem.code == code)
    }
}
