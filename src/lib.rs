//! Provenance verification for the release artifact management platform.
//!
//! The verifier reads a local provenance document and checks three anchors:
//! material digests, the builder identity, and the artifact digest. Unknown
//! provenance formats are reported for manual review and can never become a
//! successful verification.

pub mod artifact;
pub mod digest;
pub mod error;
pub mod model;
pub mod provenance;
pub mod release;
pub mod render;
pub mod verify;

pub use error::{ProvenanceError, ProvenanceResult};
pub use model::{
    ArtifactEvidence, BuilderCheck, ChainLink, ChainStatus, CheckOutcome, MaterialEvidence,
    MaterialInput, ProvenanceDocument, ReleaseSpec, VerificationReport, VerificationStatus,
};
pub use release::{ReleaseSource, load_release};
pub use verify::{VerifyOptions, verify};
