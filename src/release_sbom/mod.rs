//! Automatic SBOM generation for the release artifact management platform.

pub mod artifact;
pub mod error;
pub mod model;
pub mod pipeline;
pub mod sbom;

pub use error::{SbomError, SbomResult};
pub use model::{BuildConfig, Package, ProjectInfo, ReleaseRequest};
pub use pipeline::{DirUploader, LOG_FILE_NAME, ReleaseRunner, SBOM_FILE_NAME, Uploader};
