# Signed Evidence Package

One-click generation of tamper-evident evidence packages for external review
of incident investigations. Each package bundles the incident timeline, the
raw evidence files with checksums, the source/collection configuration and the
exporter identity, then signs everything with a local Ed25519 key. Replacing,
adding or removing any file — or editing the manifest — makes verification
fail.

## Stack

- Python 3.12
- FastAPI (HTTP API, runnable with uvicorn)
- SQLite (incident, timeline, source, file and exporter metadata)
- pytest (all tests use pytest; data lives in repository `fixtures/`)
- `cryptography` for Ed25519 signatures and SHA-256 content hashes

## Layout

- `src/evidence_pack/`
  - `packager.py` — assembles and signs a package in one call
  - `verifier.py` — independent re-hash and signature verification
  - `signing.py` — local Ed25519 key generation, loading, sign/verify
  - `hashing.py` — streaming SHA-256
  - `database.py` — SQLite schema and metadata queries
  - `seed.py` — loads repository fixtures into SQLite
  - `api.py` — FastAPI application
  - `cli.py` — `evidence-pack` command line
- `fixtures/` — seed data (`seed.json`), raw evidence files and test key
- `tests/` — pytest suite (database, packaging, tamper cases, API, CLI)

## Setup

```bash
uv venv --python python3.12 .venv
UV_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple \
  uv pip install --python .venv/bin/python -e ".[test]"
```

## One-click export (CLI)

```bash
# 1. Load fixture data into SQLite
evidence-pack init-db --database out/incident.sqlite3 --seed fixtures/seed.json

# 2. Generate and sign the package (a local key pair is created on first use)
evidence-pack export \
  --database out/incident.sqlite3 \
  --incident-id INC-2026-1127-01 \
  --exporter-id EMP-1042 \
  --output out/packages

# 3. Verify (the exact command is also written into VERIFY.txt)
evidence-pack verify out/packages/evidence-INC-2026-1127-01-<timestamp>-<id>
```

A fresh local key pair can be created explicitly with:

```bash
evidence-pack keys --private-key keys/evidence_private.pem \
                   --public-key  keys/evidence_public.pem
```

## HTTP API

```bash
PYTHONPATH=src .venv/bin/python -m uvicorn evidence_pack.api:app --port 8000
```

- `GET  /health`
- `POST /database/init` — seed a database from a fixture file
- `POST /packages/export` — generate and sign a package
- `POST /packages/verify` — verify a package, returns `{"valid": ...}`

## Package contents

```
evidence-<incident>-<timestamp>-<id>/
├── manifest.json      # canonical, signed manifest (see below)
├── manifest.sig       # Ed25519 signature over the canonical manifest
├── VERIFY.txt         # copy-paste verification commands (CLI + curl)
└── files/             # byte-for-byte copies of the raw evidence files
    ├── logs/
    ├── configs/
    └── screenshots/
```

The signed manifest contains:

- `incident` and the ordered `timeline`
- `source_configuration` (collector, location, retention and related config)
- `exporter` identity (id, name, team, email)
- `files`: relative path, original source path, media type, size and
  SHA-256 hash of every evidence file
- `public_key_pem`, `signing_algorithm` (Ed25519), `hash_algorithm`
  (sha256), `created_at` and a `manifest_self_hash`

## Why any replacement fails verification

1. Every evidence file is hashed at export time; verification recomputes each
   SHA-256 and compares it with the manifest. A replaced file — even a
   same-length, single-byte change — produces a different hash.
2. Missing files and undeclared files added under `files/` are both rejected.
3. The manifest itself is serialized canonically and signed with Ed25519.
   Editing any field (including re-hashing a tampered file to "heal" the
   manifest) invalidates both the self-hash and the signature, because the
   attacker does not hold the local private key.
4. Verification only trusts the public key embedded in the manifest for the
   signature check; the private key never leaves the exporter machine.

## Tests

```bash
.venv/bin/python -m pytest
```

The suite covers the clean round trip plus tamper cases: modified file,
same-size replacement, removed file, added file, edited manifest, replaced
signature, and a re-signed-manifest attack without the private key.
