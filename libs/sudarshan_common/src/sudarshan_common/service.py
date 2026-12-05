"""The FastAPI skeleton every Sudarshan service shares (F0-2).

Liveness and readiness live here once instead of nine times. `/readyz` is a plain
"the process is up" answer in Phase 0: no service has a dependency to check yet.
Each part tightens its own readiness when it gains one (Redpanda in P0-4,
Postgres in P1-7).
"""

from __future__ import annotations

from fastapi import FastAPI


def create_app(service: str) -> FastAPI:
    """Build the Sudarshan service app for `service`, with `/healthz` and `/readyz`."""
    app = FastAPI(title=f"Sudarshan {service}")

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok", "service": service}

    @app.get("/readyz")
    async def readyz() -> dict[str, str]:
        return {"status": "ready", "service": service}

    return app
