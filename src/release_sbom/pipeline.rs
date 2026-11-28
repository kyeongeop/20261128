//! Release pipeline that gates SBOM upload on successful generation.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::artifact::{ArtifactSummary, inspect, safe_join};
use crate::error::{SBOM_UPLOAD, SBOM_WRITE, SbomError, SbomResult};
use crate::model::ReleaseRequest;
use crate::sbom::{build_document, to_canonical_json};

pub const LOG_FILE_NAME: &str = "sbom-build.log";
pub const SBOM_FILE_NAME: &str = "release.cdx.json";

/// Upload sink used by the platform. Implementations must not partially publish
/// data: either the whole SBOM is published or an error is returned.
pub trait Uploader {
    fn upload(&self, sbom_path: &Path) -> SbomResult<()>;
}

/// Filesystem-backed uploader used by the CLI and tests: the SBOM is copied
/// atomically (temp file + rename) into the upload directory.
pub struct DirUploader {
    upload_dir: PathBuf,
}

impl DirUploader {
    pub fn new(upload_dir: PathBuf) -> Self {
        Self { upload_dir }
    }
}

impl Uploader for DirUploader {
    fn upload(&self, sbom_path: &Path) -> SbomResult<()> {
        fs::create_dir_all(&self.upload_dir)
            .map_err(|err| SbomError::io(SBOM_UPLOAD, "cannot prepare upload directory", err))?;
        let destination = self.upload_dir.join(SBOM_FILE_NAME);
        let temp = self.upload_dir.join(format!("{SBOM_FILE_NAME}.tmp"));
        fs::copy(sbom_path, &temp)
            .map_err(|err| SbomError::io(SBOM_UPLOAD, "cannot stage uploaded SBOM", err))?;
        fs::rename(&temp, &destination)
            .map_err(|err| SbomError::io(SBOM_UPLOAD, "cannot publish SBOM", err))?;
        Ok(())
    }
}

pub struct ReleaseRunner {
    artifact_root: PathBuf,
    stage_dir: PathBuf,
    log_lines: Vec<String>,
}

impl ReleaseRunner {
    pub fn new(artifact_root: PathBuf, stage_dir: PathBuf) -> Self {
        Self {
            artifact_root,
            stage_dir,
            log_lines: Vec::new(),
        }
    }

    fn log(&mut self, line: impl Into<String>) {
        self.log_lines.push(line.into());
    }

    pub fn log_path(&self) -> PathBuf {
        self.stage_dir.join(LOG_FILE_NAME)
    }

    pub fn staged_sbom_path(&self) -> PathBuf {
        self.stage_dir.join(SBOM_FILE_NAME)
    }

    fn flush_log(&self) -> SbomResult<()> {
        fs::create_dir_all(&self.stage_dir)
            .map_err(|err| SbomError::io(SBOM_WRITE, "cannot create staging directory", err))?;
        let mut file = fs::File::create(self.log_path())
            .map_err(|err| SbomError::io(SBOM_WRITE, "cannot write build log", err))?;
        for line in &self.log_lines {
            writeln!(file, "{line}")
                .map_err(|err| SbomError::io(SBOM_WRITE, "cannot write build log", err))?;
        }
        Ok(())
    }

    /// Run the release flow.
    ///
    /// On any failure the build log is retained in the staging directory and no
    /// upload is attempted. On success the SBOM is staged, then uploaded.
    pub fn run<U: Uploader>(
        &mut self,
        request: &ReleaseRequest,
        uploader: &U,
    ) -> SbomResult<PathBuf> {
        match self.execute(request, uploader) {
            Ok(path) => {
                self.log(format!("SBOM uploaded from `{}`", path.display()));
                self.flush_log()?;
                Ok(path)
            }
            Err(err) => {
                self.log(format!("FAILED {err}"));
                self.log("SBOM upload blocked; build log retained".to_owned());
                let _ = self.flush_log();
                Err(err)
            }
        }
    }

    fn execute<U: Uploader>(
        &mut self,
        request: &ReleaseRequest,
        uploader: &U,
    ) -> SbomResult<PathBuf> {
        self.log(format!(
            "project {} {}",
            request.project.name, request.project.version
        ));
        self.log(format!(
            "build profile={} target={} rustc={}",
            request.build.profile, request.build.target, request.build.rustc
        ));
        self.log(format!("packages={}", request.packages.len()));

        let mut summaries: Vec<ArtifactSummary> = Vec::with_capacity(request.artifacts.len());
        for artifact in &request.artifacts {
            let full_path = safe_join(&self.artifact_root, &artifact.path)?;
            let summary = inspect(&artifact.path, &full_path)?;
            self.log(format!(
                "artifact {} sha256={} format={} arch={}",
                summary.relative_path, summary.sha256, summary.format, summary.architecture
            ));
            summaries.push(summary);
        }

        let document = build_document(request, &summaries);
        let bytes = to_canonical_json(&document);

        fs::create_dir_all(&self.stage_dir)
            .map_err(|err| SbomError::io(SBOM_WRITE, "cannot create staging directory", err))?;
        let sbom_path = self.staged_sbom_path();
        let temp_path = self.stage_dir.join(format!("{SBOM_FILE_NAME}.tmp"));
        fs::write(&temp_path, &bytes)
            .map_err(|err| SbomError::io(SBOM_WRITE, "cannot write SBOM", err))?;
        fs::rename(&temp_path, &sbom_path)
            .map_err(|err| SbomError::io(SBOM_WRITE, "cannot finalize SBOM", err))?;
        self.log(format!("SBOM staged at `{}`", sbom_path.display()));

        uploader.upload(&sbom_path)?;
        Ok(sbom_path)
    }
}
