from __future__ import annotations

from pathlib import Path

from evidence_pack.cli import main


def test_cli_export_and_verify(
    db_path: Path, key_paths: tuple[Path, Path], workspace: Path, capsys
) -> None:
    private_key, public_key = key_paths
    export_code = main(
        [
            "export",
            "--database", str(db_path),
            "--incident-id", "INC-2026-1127-01",
            "--exporter-id", "EMP-1042",
            "--output", str(workspace / "cli-out"),
            "--private-key", str(private_key),
            "--public-key", str(public_key),
        ]
    )
    assert export_code == 0
    printed = capsys.readouterr().out
    assert "verify command" in printed

    package_dir = Path(printed.split("evidence package:")[1].splitlines()[0].strip())
    assert package_dir.is_dir()

    assert main(["verify", str(package_dir)]) == 0

    tampered = package_dir / "files" / "configs" / "billing.yaml"
    tampered.write_text("service: compromised\n", encoding="utf-8")
    assert main(["verify", str(package_dir)]) == 2


def test_cli_keys_generates_new_pair(workspace: Path) -> None:
    private_key = workspace / "newkeys" / "private.pem"
    public_key = workspace / "newkeys" / "public.pem"
    assert main(
        [
            "keys",
            "--private-key", str(private_key),
            "--public-key", str(public_key),
        ]
    ) == 0
    assert private_key.is_file()
    assert "BEGIN PRIVATE KEY" in private_key.read_text()
    assert "BEGIN PUBLIC KEY" in public_key.read_text()
