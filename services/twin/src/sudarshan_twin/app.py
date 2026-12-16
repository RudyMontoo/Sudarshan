"""2 Digital Twin — FastAPI app (F0-2), with DT-1's routes mounted.

`/readyz` is the first readiness in Sudarshan with a real dependency behind it, which
`libs/sudarshan_common/service.py` has promised since P0-1 ("Postgres in P1-7").

It is gated on a database being *configured* (`SUDARSHAN_POSTGRES_DSN`, or the
`SUDARSHAN_POSTGRES_HOST` compose uses — `db.postgres_is_configured`) rather than
probing unconditionally:
without the variable there is nothing but a laptop default to connect to, and a
unit-test
process answering 503 would be saying "not ready" about a service that has no database
to
be ready for. With the variable set — every real deployment, and compose — an
unreachable
database is a genuine 503, which is what stops a Kubernetes Service from routing a push
to a twin that cannot store it.

The DT-1 routes are mounted on the same condition, for the same reason: they would have
nowhere to write without a database, and F0-2's health suite imports this module with no
Postgres anywhere.
"""

from __future__ import annotations

import logging

from fastapi import FastAPI
from sudarshan_common.db import connect, postgres_is_configured
from sudarshan_common.service import create_app

from sudarshan_twin.api import TwinServices, mount
from sudarshan_twin.config import TwinConfig
from sudarshan_twin.stores import (
    PostgresCallSiteStore,
    PostgresDependencyStore,
    PostgresRepoStore,
    PostgresSnapshotQueueStore,
)

logger = logging.getLogger(__name__)


def postgres_is_reachable() -> bool:
    """One short-lived probe. Returns False rather than raising, so `/readyz` can
    answer."""
    if not postgres_is_configured():
        return True  # nothing configured to probe; see the module docstring
    try:
        connection = connect()
    except Exception:
        logger.warning("readiness: could not connect to Postgres", exc_info=True)
        return False
    try:
        connection.execute("SELECT 1")
        return True
    except Exception:
        logger.warning("readiness: Postgres rejected SELECT 1", exc_info=True)
        return False
    finally:
        connection.close()


def build_app() -> FastAPI:
    """The twin's app: health, readiness, and — when a database is configured — DT-1."""
    app = create_app("twin", readiness=postgres_is_reachable)

    if not postgres_is_configured():
        return app

    config = TwinConfig.from_env()
    connection = connect()
    return mount(
        app,
        TwinServices(
            repos=PostgresRepoStore(connection),
            dependencies=PostgresDependencyStore(connection),
            call_sites=PostgresCallSiteStore(connection),
            queue=PostgresSnapshotQueueStore(connection),
            webhook_secret=config.webhook_secret,
        ),
    )


app = build_app()
