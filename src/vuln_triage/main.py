"""Command-line entry point: ``vuln-triage`` serves the FastAPI app."""

from __future__ import annotations

import uvicorn


def main() -> None:
    uvicorn.run("vuln_triage.app:app", host="127.0.0.1", port=8000, reload=False)


if __name__ == "__main__":
    main()
