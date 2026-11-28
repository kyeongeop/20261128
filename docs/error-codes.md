# SBOM Error Codes

All pipeline failures surface an `SbomError` carrying a stable numeric code,
rendered as `SBOM-E<code>: <message>` (for example `SBOM-E1008: ...`).

These codes are part of the release platform contract. Existing numbers must
never be renumbered, renamed, or reused; new failure modes only append new
codes. The source of truth is `src/release_sbom/error.rs`.

| Code | Constant | Failure mode |
| --- | --- | --- |
| 1001 | `REQUEST_PARSE` | Request file is not syntactically valid JSON. |
| 1002 | `REQUEST_MALFORMED` | JSON is valid but a required field has the wrong shape or type. |
| 1003 | `PROJECT_INVALID` | Project `name` or `version` is missing or empty. |
| 1004 | `PACKAGE_INVALID` | A package entry is missing `name`, `version`, or `package_manager`, or uses a wrong field type. |
| 1005 | `PACKAGE_DUPLICATE` | Two package entries have the same name, version, manager, and vendored flag. |
| 1006 | `BUILD_CONFIG_INVALID` | Build configuration field is missing, empty, or has the wrong type. |
| 1007 | `ARTIFACT_PATH_INVALID` | Artifact path is empty, absolute, contains `..`, or resolves outside the artifact root. |
| 1008 | `ARTIFACT_MISSING` | Artifact path passes validation but no regular file exists at that location. |
| 1009 | `ARTIFACT_DIGEST` | Artifact cannot be opened or read while computing the digest. |
| 1010 | `SBOM_WRITE` | Staging directory or SBOM file cannot be written. |
| 1011 | `SBOM_UPLOAD` | Upload sink rejected or could not publish the generated SBOM. |

## Failure semantics

On every failure the runner writes the build log to the staging directory
(`sbom-build.log`) and returns the error before any upload call. The upload
sink is only invoked after the complete SBOM has been staged atomically.
