"""Command-line interface for one-click export and verification."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .config import pretty_json
from .packager import build_package
from .seed import seed_from_file
from .signing import generate_private_key, save_key_pair
from .verifier import verify_package


def _add_key_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--private-key",
        type=Path,
        default=Path("keys/evidence_private.pem"),
    )
    parser.add_argument(
        "--public-key",
        type=Path,
        default=Path("keys/evidence_public.pem"),
    )


def cmd_init_db(args: argparse.Namespace) -> int:
    seed_from_file(args.database, args.seed)
    print(f"initialized database at {args.database}")
    return 0


def cmd_keys(args: argparse.Namespace) -> int:
    if args.private_key.exists() and not args.force:
        print(f"refusing to overwrite existing key {args.private_key} (use --force)")
        return 1
    private_key = generate_private_key()
    save_key_pair(private_key, args.private_key, args.public_key)
    print(f"private key: {args.private_key}")
    print(f"public key:  {args.public_key}")
    return 0


def cmd_export(args: argparse.Namespace) -> int:
    result = build_package(
        db_path=args.database,
        incident_id=args.incident_id,
        exporter_id=args.exporter_id,
        output_root=args.output,
        private_key_path=args.private_key,
        public_key_path=args.public_key,
    )
    print(f"evidence package: {result.package_dir}")
    print(f"manifest:         {result.manifest_path}")
    print(f"signature:        {result.signature_path}")
    print(f"files signed:     {result.file_count}")
    print(f"verify command:   evidence-pack verify {result.package_dir}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    result = verify_package(args.package_dir)
    print(pretty_json(result.as_dict()))
    return 0 if result.valid else 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="evidence-pack")
    subparsers = parser.add_subparsers(dest="command", required=True)

    init_db = subparsers.add_parser("init-db", help="seed a SQLite database")
    init_db.add_argument("--database", type=Path, required=True)
    init_db.add_argument("--seed", type=Path, required=True)
    init_db.set_defaults(func=cmd_init_db)

    keys = subparsers.add_parser("keys", help="generate a local Ed25519 key pair")
    _add_key_args(keys)
    keys.add_argument("--force", action="store_true")
    keys.set_defaults(func=cmd_keys)

    export = subparsers.add_parser(
        "export", help="one-click generate and sign an evidence package"
    )
    export.add_argument("--database", type=Path, required=True)
    export.add_argument("--incident-id", required=True)
    export.add_argument("--exporter-id", required=True)
    export.add_argument("--output", type=Path, default=Path("out"))
    _add_key_args(export)
    export.set_defaults(func=cmd_export)

    verify = subparsers.add_parser("verify", help="verify a signed package")
    verify.add_argument("package_dir", type=Path)
    verify.set_defaults(func=cmd_verify)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (KeyError, FileNotFoundError) as exc:
        print(json.dumps({"valid": False, "errors": [str(exc)]}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
