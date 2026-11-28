//! Three-anchor provenance verification and verification-chain assembly.

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use crate::artifact::inspect_artifact;
use crate::digest::sha256_file;
use crate::error::{
    ARTIFACT_DIGEST_MISMATCH, ARTIFACT_READ, BUILDER_MISMATCH, BUILDER_NOT_TRUSTED,
    MATERIAL_DIGEST_MISMATCH, MATERIAL_UNRESOLVED, PROVENANCE_DIGEST_INVALID,
    PROVENANCE_FIELD_MISSING, PROVENANCE_PARSE, PROVENANCE_READ,
};
use crate::model::{
    ArtifactEvidence, BuilderCheck, ChainLink, ChainStatus, CheckOutcome, MaterialEvidence,
    Problem, ProvenanceDocument, ProvenanceFormat, ReleaseSpec, VerificationReport,
    VerificationStatus,
};
use crate::provenance::parse_provenance;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerifyOptions {
    pub trusted_builders: Vec<String>,
    pub require_material_content: bool,
}

impl VerifyOptions {
    pub fn for_builder(builder: impl Into<String>) -> Self {
        Self {
            trusted_builders: vec![builder.into()],
            require_material_content: false,
        }
    }

    pub fn trusted_builders(mut self, builders: Vec<String>) -> Self {
        self.trusted_builders = builders;
        self
    }

    pub fn require_material_content(mut self, required: bool) -> Self {
        self.require_material_content = required;
        self
    }
}

pub fn verify(spec: &ReleaseSpec, options: &VerifyOptions) -> VerificationReport {
    let (artifact, artifact_read) = inspect(spec);
    let (provenance, provenance_problem) = load_provenance(&spec.provenance);

    let parse_failed = provenance_problem
        .as_ref()
        .is_some_and(|problem| problem.code == PROVENANCE_PARSE);
    let provenance_unreadable = provenance_problem
        .as_ref()
        .is_some_and(|problem| problem.code == PROVENANCE_READ);
    let provenance_invalid = parse_failed || provenance_unreadable;
    let unknown_format = provenance.format == ProvenanceFormat::Unknown && !provenance_invalid;

    let mut problems = Vec::new();
    if let Some(problem) = provenance_problem.clone() {
        problems.push(problem);
    }
    problems.extend(provenance.problems.iter().cloned());

    let provenance_outcome = match (provenance_invalid, unknown_format) {
        (true, _) => CheckOutcome::failed(
            "provenance could not be parsed",
            provenance.problems.clone(),
        ),
        (_, true) => CheckOutcome::pending(
            "unknown provenance format; pending manual confirmation",
            provenance.problems.clone(),
        ),
        _ => CheckOutcome::passed(format!(
            "{} provenance parsed from {}",
            provenance.format.as_str(),
            spec.provenance.display()
        )),
    };

    let artifact_outcome = artifact_digest_check(&artifact, &provenance, artifact_read.as_ref());
    let builder = builder_check(spec, options, &provenance);
    let (material_outcome, materials) = material_check(
        spec,
        options,
        &provenance,
        provenance_invalid || unknown_format,
    );

    problems.extend(artifact_outcome.problems.iter().cloned());
    problems.extend(builder.outcome.problems.iter().cloned());
    problems.extend(material_outcome.problems.iter().cloned());

    let status = verdict(
        provenance_invalid,
        unknown_format,
        &provenance_outcome,
        &artifact_outcome,
        &builder.outcome,
        &material_outcome,
    );
    let mut chain = build_chain(
        spec,
        &artifact,
        &provenance,
        &provenance_outcome,
        &artifact_outcome,
        &builder,
        &material_outcome,
        status,
    );
    if provenance_invalid || unknown_format {
        mark_unevaluated(&mut chain);
    }
    deduplicate_problems(&mut problems);

    VerificationReport {
        schema_version: 1,
        package: spec.package.clone(),
        version: spec.version.clone(),
        expected_builder: spec.builder.clone(),
        status,
        artifact,
        provenance_path: spec.provenance.display().to_string(),
        provenance_format: provenance.format.as_str().to_owned(),
        artifact_digest: artifact_outcome,
        builder,
        material_digest: material_outcome,
        materials,
        chain,
        problems,
    }
}

fn inspect(spec: &ReleaseSpec) -> (ArtifactEvidence, Option<Problem>) {
    let display = spec.artifact.display().to_string();
    match inspect_artifact(&spec.artifact, &display) {
        Ok(artifact) => (artifact, None),
        Err(err) => (
            ArtifactEvidence {
                path: display,
                file_name: spec
                    .artifact
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "artifact".to_owned()),
                size: 0,
                sha256: String::new(),
                format: "unreadable".to_owned(),
                architecture: "unknown".to_owned(),
            },
            Some(Problem::new(ARTIFACT_READ, err.message)),
        ),
    }
}

fn load_provenance(path: &Path) -> (ProvenanceDocument, Option<Problem>) {
    match fs::read(path) {
        Ok(bytes) => match parse_provenance(&bytes) {
            Ok(document) => (document, None),
            Err(err) => {
                let problem = Problem::new(PROVENANCE_PARSE, err.message);
                (
                    ProvenanceDocument::unknown(vec![problem.clone()]),
                    Some(problem),
                )
            }
        },
        Err(err) => {
            let message = format!("cannot read provenance `{}`: {err}", path.display());
            (
                ProvenanceDocument::unknown(vec![Problem::new(PROVENANCE_READ, message.clone())]),
                Some(Problem::new(PROVENANCE_READ, message)),
            )
        }
    }
}

fn artifact_digest_check(
    artifact: &ArtifactEvidence,
    provenance: &ProvenanceDocument,
    read_problem: Option<&Problem>,
) -> CheckOutcome {
    if let Some(problem) = read_problem {
        return CheckOutcome::failed("artifact could not be read", vec![problem.clone()]);
    }
    if provenance.format == ProvenanceFormat::Unknown {
        return CheckOutcome::pending(
            "artifact digest not evaluated for unknown provenance format",
            Vec::new(),
        );
    }
    let Some(declared) = provenance.artifact_sha256.as_deref() else {
        return CheckOutcome::failed(
            "artifact digest is missing from provenance",
            vec![Problem::new(
                PROVENANCE_FIELD_MISSING,
                "artifact digest is missing from provenance",
            )],
        );
    };
    if declared != artifact.sha256 {
        return CheckOutcome::failed(
            "artifact digest mismatch",
            vec![Problem::new(
                ARTIFACT_DIGEST_MISMATCH,
                format!(
                    "artifact digest mismatch: provenance declares {declared}, local artifact is {}",
                    artifact.sha256
                ),
            )],
        );
    }
    CheckOutcome::passed(format!("artifact sha256 {declared} matches provenance"))
}

fn builder_check(
    spec: &ReleaseSpec,
    options: &VerifyOptions,
    provenance: &ProvenanceDocument,
) -> BuilderCheck {
    if provenance.format == ProvenanceFormat::Unknown {
        return BuilderCheck {
            expected: spec.builder.clone(),
            declared: provenance.builder_id.clone(),
            trusted: false,
            outcome: CheckOutcome::pending(
                "builder identity not evaluated for unknown provenance format",
                Vec::new(),
            ),
        };
    }
    let declared = provenance.builder_id.clone();
    let Some(declared_id) = declared.as_deref() else {
        return BuilderCheck {
            expected: spec.builder.clone(),
            declared,
            trusted: false,
            outcome: CheckOutcome::failed(
                "builder identity is missing from provenance",
                vec![Problem::new(
                    PROVENANCE_FIELD_MISSING,
                    "builder identity is missing from provenance",
                )],
            ),
        };
    };

    let trusted_ids: HashSet<&str> = if options.trusted_builders.is_empty() {
        std::iter::once(spec.builder.as_str()).collect()
    } else {
        options
            .trusted_builders
            .iter()
            .map(String::as_str)
            .collect()
    };
    let trusted = trusted_ids.contains(declared_id);
    if declared_id != spec.builder {
        return BuilderCheck {
            expected: spec.builder.clone(),
            declared: declared.clone(),
            trusted,
            outcome: CheckOutcome::failed(
                "builder identity mismatch",
                vec![Problem::new(
                    BUILDER_MISMATCH,
                    format!(
                        "builder mismatch: expected {}, provenance declares {declared_id}",
                        spec.builder
                    ),
                )],
            ),
        };
    }
    if !trusted {
        return BuilderCheck {
            expected: spec.builder.clone(),
            declared: declared.clone(),
            trusted,
            outcome: CheckOutcome::failed(
                "builder is not trusted",
                vec![Problem::new(
                    BUILDER_NOT_TRUSTED,
                    format!("builder {declared_id} is not in the trusted builder set"),
                )],
            ),
        };
    }
    BuilderCheck {
        expected: spec.builder.clone(),
        declared: declared.clone(),
        trusted,
        outcome: CheckOutcome::passed(format!(
            "builder {declared_id} matches the expected trusted builder"
        )),
    }
}

fn material_check(
    spec: &ReleaseSpec,
    options: &VerifyOptions,
    provenance: &ProvenanceDocument,
    skip: bool,
) -> (CheckOutcome, Vec<MaterialEvidence>) {
    if skip {
        let evidence = provenance
            .materials
            .iter()
            .map(|material| MaterialEvidence {
                uri: material.uri.clone(),
                declared_sha256: material.sha256.clone(),
                local_path: None,
                actual_sha256: None,
                status: ChainStatus::Pending,
                detail: "not evaluated for unrecognized or unreadable provenance".to_owned(),
            })
            .collect();
        return (
            CheckOutcome::pending("material digests not evaluated", Vec::new()),
            evidence,
        );
    }

    if provenance.materials.is_empty() {
        return (
            CheckOutcome::failed(
                "provenance does not declare any material digests",
                vec![Problem::new(
                    PROVENANCE_FIELD_MISSING,
                    "provenance does not declare any material digests",
                )],
            ),
            Vec::new(),
        );
    }

    let mut evidence = Vec::with_capacity(provenance.materials.len());
    let mut problems = Vec::new();
    let mut used_inputs = HashSet::new();
    let mut content_count = 0usize;
    let mut extra_material = false;

    for declared in &provenance.materials {
        let mut item = MaterialEvidence {
            uri: declared.uri.clone(),
            declared_sha256: declared.sha256.clone(),
            local_path: None,
            actual_sha256: None,
            status: ChainStatus::Pending,
            detail: String::new(),
        };
        let Some(declared_digest) = declared.sha256.as_deref() else {
            item.status = ChainStatus::Failed;
            item.detail = match declared.raw_digest.as_deref() {
                Some(raw) => format!("invalid or unsupported digest `{raw}`"),
                None => "material digest is missing".to_owned(),
            };
            let code = if declared.raw_digest.is_some() {
                PROVENANCE_DIGEST_INVALID
            } else {
                PROVENANCE_FIELD_MISSING
            };
            problems.push(Problem::new(
                code,
                format!("material {} has no valid SHA-256 digest", declared.uri),
            ));
            evidence.push(item);
            continue;
        };

        let input = find_material_input(spec, declared, &used_inputs);
        let Some(input) = input else {
            if options.require_material_content {
                item.status = ChainStatus::Pending;
                item.detail = "local material content is required but was not supplied".to_owned();
                problems.push(Problem::new(
                    MATERIAL_UNRESOLVED,
                    format!(
                        "material {} is declared but no local content was supplied",
                        declared.uri
                    ),
                ));
            } else {
                item.status = ChainStatus::Info;
                item.detail =
                    "declared digest is well formed; local content not supplied".to_owned();
            }
            evidence.push(item);
            continue;
        };

        used_inputs.insert(input.uri.clone());
        item.local_path = Some(input.path.display().to_string());
        match sha256_file(&input.path) {
            Ok(actual) => {
                content_count += 1;
                item.actual_sha256 = Some(actual.clone());
                if actual == declared_digest {
                    item.status = ChainStatus::Passed;
                    item.detail = "local material content matches the declared digest".to_owned();
                } else {
                    item.status = ChainStatus::Failed;
                    item.detail =
                        "local material content does not match the declared digest".to_owned();
                    problems.push(Problem::new(
                        MATERIAL_DIGEST_MISMATCH,
                        format!(
                            "material digest mismatch for {}: provenance declares {}, local content is {actual}",
                            declared.uri, declared_digest
                        ),
                    ));
                }
            }
            Err(err) => {
                item.status = ChainStatus::Failed;
                item.detail = format!("cannot read local material: {err}");
                problems.push(Problem::new(
                    MATERIAL_UNRESOLVED,
                    format!("cannot read material {}: {err}", declared.uri),
                ));
            }
        }
        evidence.push(item);
    }

    for input in &spec.materials {
        if !used_inputs.contains(&input.uri) {
            extra_material = true;
            problems.push(Problem::new(
                MATERIAL_UNRESOLVED,
                format!(
                    "local material `{}` is not declared in provenance",
                    input.uri
                ),
            ));
        }
    }

    let status = if evidence
        .iter()
        .any(|item| item.status == ChainStatus::Failed)
        || extra_material
    {
        ChainStatus::Failed
    } else if evidence
        .iter()
        .any(|item| item.status == ChainStatus::Pending)
    {
        ChainStatus::Pending
    } else {
        ChainStatus::Passed
    };
    let summary = if content_count > 0 {
        format!(
            "{content_count} of {} material digests checked against local content",
            evidence.len()
        )
    } else {
        format!(
            "{} declared material digests are well formed",
            evidence.len()
        )
    };
    let outcome = match status {
        ChainStatus::Failed => CheckOutcome::failed(summary, problems),
        ChainStatus::Pending => CheckOutcome::pending(summary, problems),
        _ => CheckOutcome::passed(summary),
    };
    (outcome, evidence)
}

fn find_material_input<'a>(
    spec: &'a ReleaseSpec,
    declared: &crate::model::DeclaredMaterial,
    used: &HashSet<String>,
) -> Option<&'a crate::model::MaterialInput> {
    spec.materials
        .iter()
        .filter(|input| !used.contains(&input.uri))
        .find(|input| input.uri == declared.uri)
        .or_else(|| {
            let declared_base = uri_basename(&declared.uri);
            spec.materials
                .iter()
                .filter(|input| !used.contains(&input.uri))
                .find(|input| uri_basename(&input.uri) == declared_base)
        })
}

fn uri_basename(uri: &str) -> &str {
    let without_query = uri.split(['?', '#']).next().unwrap_or(uri);
    without_query
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(without_query)
}

fn verdict(
    provenance_invalid: bool,
    unknown_format: bool,
    provenance: &CheckOutcome,
    artifact: &CheckOutcome,
    builder: &CheckOutcome,
    materials: &CheckOutcome,
) -> VerificationStatus {
    if provenance_invalid
        || provenance.status == ChainStatus::Failed
        || artifact.status == ChainStatus::Failed
        || builder.status == ChainStatus::Failed
        || materials.status == ChainStatus::Failed
    {
        return VerificationStatus::Failed;
    }
    if unknown_format
        || provenance.status == ChainStatus::Pending
        || artifact.status == ChainStatus::Pending
        || builder.status == ChainStatus::Pending
        || materials.status == ChainStatus::Pending
    {
        return VerificationStatus::ManualReview;
    }
    if provenance.status == ChainStatus::Passed
        && artifact.status == ChainStatus::Passed
        && builder.status == ChainStatus::Passed
        && matches!(materials.status, ChainStatus::Passed | ChainStatus::Info)
    {
        VerificationStatus::Verified
    } else {
        VerificationStatus::ManualReview
    }
}

#[allow(clippy::too_many_arguments)]
fn build_chain(
    spec: &ReleaseSpec,
    artifact: &ArtifactEvidence,
    provenance: &ProvenanceDocument,
    provenance_outcome: &CheckOutcome,
    artifact_outcome: &CheckOutcome,
    builder: &BuilderCheck,
    material_outcome: &CheckOutcome,
    status: VerificationStatus,
) -> Vec<ChainLink> {
    let artifact_status = if artifact.format == "unreadable" {
        ChainStatus::Failed
    } else if provenance.format == ProvenanceFormat::Unknown {
        ChainStatus::Info
    } else {
        ChainStatus::Passed
    };
    let mut chain = vec![
        ChainLink::new(
            "artifact",
            "产物摘要 / Artifact digest",
            artifact_status,
            format!(
                "{} bytes, sha256={}, format={}, arch={}",
                artifact.size, artifact.sha256, artifact.format, artifact.architecture
            ),
        ),
        ChainLink::new(
            "provenance",
            "来源证明 / Provenance",
            provenance_outcome.status,
            format!(
                "{} ({})",
                spec.provenance.display(),
                provenance.format.as_str()
            ),
        ),
        ChainLink::new(
            "subject",
            "声明产物摘要 / Declared subject",
            artifact_outcome.status,
            provenance
                .artifact_sha256
                .as_deref()
                .unwrap_or("unknown subject digest")
                .to_owned(),
        ),
        ChainLink::new(
            "builder",
            "构建器标识 / Builder identity",
            builder.outcome.status,
            format!(
                "expected={}, declared={}, trusted={}",
                builder.expected,
                builder.declared.as_deref().unwrap_or("unknown"),
                builder.trusted
            ),
        ),
        ChainLink::new(
            "materials",
            "材料摘要 / Material digests",
            material_outcome.status,
            material_outcome.summary.clone(),
        ),
        ChainLink::new(
            "decision",
            "验证结论 / Decision",
            match status {
                VerificationStatus::Verified => ChainStatus::Passed,
                VerificationStatus::ManualReview => ChainStatus::Pending,
                VerificationStatus::Failed => ChainStatus::Failed,
            },
            format!("{}; trusted builder={}", status.as_str(), spec.builder),
        ),
    ];
    if provenance.format == ProvenanceFormat::Unknown {
        chain[1].detail = format!(
            "{} (unknown format; no trust fields were interpreted)",
            spec.provenance.display()
        );
    }
    chain
}

fn mark_unevaluated(chain: &mut [ChainLink]) {
    for link in chain.iter_mut().skip(2) {
        if link.status == ChainStatus::Passed {
            link.status = ChainStatus::Pending;
            link.detail = format!("{}; not evaluated", link.detail);
        }
    }
}

fn deduplicate_problems(problems: &mut Vec<Problem>) {
    let mut seen = HashSet::new();
    problems.retain(|problem| seen.insert((problem.code, problem.message.clone())));
}
