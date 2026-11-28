#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    Allow,
    Deny,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }

    pub fn strictest(self, other: Self) -> Self {
        self.max(other)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevocationStatus {
    Active,
    Revoked {
        at: Option<i64>,
        reason: Option<String>,
    },
}

impl RevocationStatus {
    pub fn is_revoked(&self) -> bool {
        matches!(self, Self::Revoked { .. })
    }

    pub fn revoked_at(&self) -> Option<i64> {
        match self {
            Self::Active => None,
            Self::Revoked { at, .. } => *at,
        }
    }

    pub fn reason(&self) -> Option<&str> {
        match self {
            Self::Active => None,
            Self::Revoked { reason, .. } => reason.as_deref(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revocation {
    pub signature_id: String,
    pub revoked_at: Option<i64>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseSignature {
    pub id: String,
    pub publisher: String,
    pub sha256: String,
    pub issued_at: i64,
    pub expires_at: i64,
    pub revocation: RevocationStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseRequest {
    pub release_id: String,
    pub product_line: String,
    pub evaluation_time: i64,
    pub artifact_sha256: String,
    pub signatures: Vec<ReleaseSignature>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignaturePolicy {
    pub id: String,
    pub description: Option<String>,
    pub enabled: bool,
    pub product_lines: Vec<String>,
    pub publishers: Vec<String>,
    pub required_signatures: usize,
    pub distinct_publishers: bool,
    pub required_publishers: Vec<String>,
    pub valid_from: Option<i64>,
    pub valid_until: Option<i64>,
}

impl SignaturePolicy {
    pub fn is_effective_at(&self, at: i64) -> bool {
        self.enabled
            && self.valid_from.is_none_or(|start| start <= at)
            && self.valid_until.is_none_or(|end| at < end)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicySet {
    pub schema_version: u64,
    pub policies: Vec<SignaturePolicy>,
    pub revocations: Vec<Revocation>,
}
