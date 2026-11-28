#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

mkdir -p fixtures/artifacts fixtures/provenance fixtures/releases

cc -c -O0 -fno-ident -fno-asynchronous-unwind-tables \
  -o fixtures/artifacts/widget.o fixtures/materials/widget.c

artifact="$(sha256sum fixtures/artifacts/widget.o | awk '{print $1}')"
material="$(sha256sum fixtures/materials/widget.c | awk '{print $1}')"
material_uri="git+https://git.internal/widget/src/widget.c"
wrong="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

cat > fixtures/provenance/slsa-valid.json <<EOF
{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [{"name": "widget.o", "digest": {"sha256": "$artifact"}}],
  "predicateType": "https://slsa.dev/provenance/v1",
  "predicate": {
    "buildDefinition": {
      "resolvedDependencies": [
        {"uri": "$material_uri", "digest": {"sha256": "$material"}}
      ]
    },
    "runDetails": {"builder": {"id": "internal-builder"}}
  }
}
EOF

cat > fixtures/provenance/compact-valid.json <<EOF
{
  "builderId": "internal-builder",
  "artifactDigest": "sha256:$(printf '%s' "$artifact" | tr 'a-f' 'A-F')",
  "materials": {"$material_uri": "SHA256:$(printf '%s' "$material" | tr 'a-f' 'A-F')"}
}
EOF

cat > fixtures/provenance/builder-mismatch.json <<EOF
{
  "builderId": "public-builder",
  "artifactDigest": "sha256:$artifact",
  "materials": {"$material_uri": "sha256:$material"}
}
EOF

cat > fixtures/provenance/builder-not-allowed.json <<EOF
{
  "builderId": "public-builder",
  "artifactDigest": "sha256:$artifact",
  "materials": {"$material_uri": "sha256:$material"}
}
EOF

cat > fixtures/provenance/artifact-mismatch.json <<EOF
{
  "builderId": "internal-builder",
  "artifactDigest": "sha256:$wrong",
  "materials": {"$material_uri": "sha256:$material"}
}
EOF

cat > fixtures/provenance/material-mismatch.json <<EOF
{
  "builderId": "internal-builder",
  "artifactDigest": "sha256:$artifact",
  "materials": {"$material_uri": "sha256:$wrong"}
}
EOF

cat > fixtures/provenance/unknown-format.json <<EOF
{
  "attestationType": "custom-attestation/v9",
  "payload": {
    "builder": "internal-builder",
    "artifactDigest": "sha256:$artifact",
    "materials": [{"uri": "$material_uri", "digest": {"sha256": "$material"}}]
  }
}
EOF

cat > fixtures/provenance/missing-fields.json <<'EOF'
{
  "predicateType": "https://slsa.dev/provenance/v1",
  "subject": [],
  "predicate": {}
}
EOF

printf '%s\n' '{"builder":' > fixtures/provenance/invalid.json

cat > fixtures/releases/valid.json <<EOF
{
  "package": {"name": "widget", "version": "1.0.0"},
  "builder": "internal-builder",
  "artifact": "../artifacts/widget.o",
  "provenance": "../provenance/slsa-valid.json",
  "materials": [{"uri": "$material_uri", "path": "../materials/widget.c"}]
}
EOF

cat > fixtures/releases/compact-valid.json <<EOF
{
  "package": {"name": "widget", "version": "1.0.0"},
  "builder": "internal-builder",
  "artifact": "../artifacts/widget.o",
  "provenance": "../provenance/compact-valid.json",
  "materials": [{"uri": "$material_uri", "path": "../materials/widget.c"}]
}
EOF

cat > fixtures/releases/builder-mismatch.json <<EOF
{
  "package": {"name": "widget", "version": "1.0.0"},
  "builder": "internal-builder",
  "artifact": "../artifacts/widget.o",
  "provenance": "../provenance/builder-mismatch.json",
  "materials": [{"uri": "$material_uri", "path": "../materials/widget.c"}]
}
EOF

cat > fixtures/releases/builder-not-allowed.json <<EOF
{
  "package": {"name": "widget", "version": "1.0.0"},
  "builder": "public-builder",
  "artifact": "../artifacts/widget.o",
  "provenance": "../provenance/builder-not-allowed.json",
  "materials": [{"uri": "$material_uri", "path": "../materials/widget.c"}]
}
EOF

cat > fixtures/releases/artifact-mismatch.json <<EOF
{
  "package": {"name": "widget", "version": "1.0.0"},
  "builder": "internal-builder",
  "artifact": "../artifacts/widget.o",
  "provenance": "../provenance/artifact-mismatch.json",
  "materials": [{"uri": "$material_uri", "path": "../materials/widget.c"}]
}
EOF

cat > fixtures/releases/material-mismatch.json <<EOF
{
  "package": {"name": "widget", "version": "1.0.0"},
  "builder": "internal-builder",
  "artifact": "../artifacts/widget.o",
  "provenance": "../provenance/material-mismatch.json",
  "materials": [{"uri": "$material_uri", "path": "../materials/widget.c"}]
}
EOF

cat > fixtures/releases/unknown-format.json <<EOF
{
  "package": {"name": "widget", "version": "1.0.0"},
  "builder": "internal-builder",
  "artifact": "../artifacts/widget.o",
  "provenance": "../provenance/unknown-format.json",
  "materials": [{"uri": "$material_uri", "path": "../materials/widget.c"}]
}
EOF

cat > fixtures/releases/missing-fields.json <<EOF
{
  "package": {"name": "widget", "version": "1.0.0"},
  "builder": "internal-builder",
  "artifact": "../artifacts/widget.o",
  "provenance": "../provenance/missing-fields.json"
}
EOF

cat > fixtures/releases/invalid-json.json <<EOF
{
  "package": {"name": "widget", "version": "1.0.0"},
  "builder": "internal-builder",
  "artifact": "../artifacts/widget.o",
  "provenance": "../provenance/invalid.json"
}
EOF

cat > fixtures/releases/material-unresolved.json <<EOF
{
  "package": {"name": "widget", "version": "1.0.0"},
  "builder": "internal-builder",
  "artifact": "../artifacts/widget.o",
  "provenance": "../provenance/slsa-valid.json"
}
EOF

printf 'generated artifact sha256: %s\nmaterial sha256: %s\n' "$artifact" "$material"
