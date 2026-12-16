"""The FastAPI skeleton every Sudarshan service shares (F0-2).

Liveness and readiness live here once instead of nine times. `/readyz` is a plain
"the process is up" answer in Phase 0: no service has a dependency to check yet.
Each part tightens its own readiness when it gains one (Redpanda in P0-4,
Postgres in P1-7).

P1-7 is the first part to tighten it, so `readiness` arrives as an optional callable
rather than being hardcoded here: the twin needs Postgres, the other eight still do not,
and a shared factory should not grow a dependency on behalf of services that have none.
The default is exactly the Phase 0 answer, which is why
`tests/services/test_health.py` is unchanged.
"""

from __future__ import annotations

from collections.abc import Callable

from fastapi import FastAPI, Response, status


def create_app(
    service: str,
    readiness: Callable[[], bool] | None = None,
    liveness: Callable[[], bool] | None = None,
) -> FastAPI:
    """Build the Sudarshan service app for `service`, with `/healthz` and `/readyz`.

    `readiness` returns False when a dependency this service cannot work without is
    unreachable; `/readyz` then answers 503, which is what stops a Kubernetes Service
    from sending it traffic. `/healthz` deliberately does **not** consult it: a
    service whose database is down is not ready, but it is alive, and restarting it
    would not bring the database back.

    `liveness` is the opposite case, and P1-9d is the first part to have one: a worker
    process whose own work loop has stopped ticking. There the HTTP server answering at
    all proves nothing — it runs in a different thread from the loop — and a restart
    *is* the right response, which is exactly what `/healthz` means to an orchestrator.
    Eight of the nine services pass nothing here and keep the paragraph above verbatim.
    """
    app = FastAPI(title=f"Sudarshan {service}")

    @app.get("/healthz")
    async def healthz(response: Response) -> dict[str, str]:
        if liveness is not None and not liveness():
            response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
            return {"status": "stalled", "service": service}
        return {"status": "ok", "service": service}

    @app.get("/readyz")
    async def readyz(response: Response) -> dict[str, str]:
        if readiness is not None and not readiness():
            response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
            return {"status": "not ready", "service": service}
        return {"status": "ready", "service": service}

    return app
