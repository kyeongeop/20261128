"""FastAPI application for evidence package generation and verification."""
from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from .packager import build_package
from .seed import seed_from_file
from .verifier import verify_package


class InitDbRequest(BaseModel):
    database: Path
    seed: Path


class ExportRequest(BaseModel):
    database: Path
    incident_id: str
    exporter_id: str
    output: Path = Path("out")
    private_key: Path = Path("keys/evidence_private.pem")
    public_key: Path = Path("keys/evidence_public.pem")


class VerifyRequest(BaseModel):
    package_path: Path = Field(description="Directory of a signed evidence package")


def create_app() -> FastAPI:
    app = FastAPI(
        title="Signed Evidence Package API",
        version="1.0.0",
        summary="Generate and verify tamper-evident incident evidence packages",
    )

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/database/init")
    def init_database(request: InitDbRequest) -> dict[str, str]:
        try:
            seed_from_file(request.database, request.seed)
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return {"database": str(request.database), "status": "initialized"}

    @app.post("/packages/export")
    def export_package(request: ExportRequest) -> dict[str, object]:
        try:
            result = build_package(
                db_path=request.database,
                incident_id=request.incident_id,
                exporter_id=request.exporter_id,
                output_root=request.output,
                private_key_path=request.private_key,
                public_key_path=request.public_key,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {
            "package_dir": str(result.package_dir),
            "manifest": str(result.manifest_path),
            "signature": str(result.signature_path),
            "verify_command": str(result.verify_command_path),
            "file_count": result.file_count,
        }

    @app.post("/packages/verify")
    def verify_endpoint(request: VerifyRequest) -> dict[str, object]:
        if not request.package_path.is_dir():
            raise HTTPException(
                status_code=404,
                detail=f"package directory not found: {request.package_path}",
            )
        result = verify_package(request.package_path)
        return result.as_dict()

    return app


app = create_app()
