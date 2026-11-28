# Provenance Error Codes

`PV-E<code>` codes are part of the release-platform contract. Existing numbers
must never be renumbered, renamed, or reused; new failure modes only append new
codes. The source of truth is `src/error.rs`.

| Code | Constant | Failure mode |
| --- | --- | --- |
| 1001 | `RELEASE_PARSE` | Release descriptor cannot be read or is not valid JSON. |
| 1002 | `RELEASE_MALFORMED` | Descriptor is valid JSON but package, builder, artifact, provenance, or materials have the wrong shape. |
| 1003 | `PROVENANCE_READ` | Local provenance file cannot be read. |
| 1004 | `PROVENANCE_PARSE` | Provenance is empty, not JSON, not an object, or cannot be parsed. |
| 1005 | `PROVENANCE_UNKNOWN_FORMAT` | Provenance shape is not recognized; manual confirmation is required. |
| 1006 | `PROVENANCE_FIELD_MISSING` | A recognized provenance shape omits builder, materials, material SHA-256, or artifact SHA-256. |
| 1007 | `PROVENANCE_DIGEST_INVALID` | A declared digest is present but is not a valid SHA-256. |
| 1008 | `ARTIFACT_READ` | Artifact cannot be read or inspected. |
| 1009 | `ARTIFACT_DIGEST_MISMATCH` | Computed artifact SHA-256 differs from the provenance subject digest. |
| 1010 | `MATERIAL_UNRESOLVED` | Local material content is missing, unreadable, extra, or required but not supplied. |
| 1011 | `MATERIAL_DIGEST_MISMATCH` | Computed local material SHA-256 differs from the declared digest. |
| 1012 | `BUILDER_MISMATCH` | Provenance builder differs from the release descriptor's expected builder. |
| 1013 | `BUILDER_NOT_TRUSTED` | Builder matches the expected ID but is outside the trusted allow-list. |
| 1014 | `REPORT_WRITE` | JSON or HTML report cannot be written. |
| 1015 | `USAGE` | Command-line usage error. |

`1007` is reserved for a recognized document carrying a malformed digest.
`1006` is used when the digest is absent entirely or when required structural
fields are missing.

## Status semantics

- `verified`: all three anchors passed.
- `failed`: any hard failure code above, such as a mismatch, damaged JSON, or
  missing required field.
- `manual_review`: unknown formats and missing optional evidence. This state is
  never rendered as verified.
