"""2 Digital Twin configuration, read from the environment once.

None of these variable names are given by a spec (the same situation P1-1's blobstore
was in), so they follow the established `SUDARSHAN_*` precedent, and
`SUDARSHAN_GITHUB_TOKEN` is deliberately *reused* from
`services/sensor_mesh/.../config.py` rather than duplicated: one GitHub credential for
the whole product is easier to rotate than two with different names.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass

from sudarshan_twin.call_sites import (
    DEFAULT_MAX_FILE_BYTES as CALL_SITE_DEFAULT_MAX_FILE_BYTES,
)
from sudarshan_twin.call_sites import (
    DEFAULT_TIMEOUT_SECONDS as CALL_SITE_DEFAULT_TIMEOUT_SECONDS,
)
from sudarshan_twin.clone import DEFAULT_MAX_BYTES, DEFAULT_TIMEOUT_SECONDS
from sudarshan_twin.worker import DEFAULT_MAX_ATTEMPTS

WEBHOOK_SECRET_ENV_VAR = "SUDARSHAN_GITHUB_WEBHOOK_SECRET"
GITHUB_TOKEN_ENV_VAR = "SUDARSHAN_GITHUB_TOKEN"  # the Sensor Mesh's name, on purpose
SYFT_PATH_ENV_VAR = "SUDARSHAN_SYFT_PATH"
SNAPSHOT_TIMEOUT_ENV_VAR = "SUDARSHAN_SNAPSHOT_TIMEOUT_SECONDS"
SNAPSHOT_MAX_BYTES_ENV_VAR = "SUDARSHAN_SNAPSHOT_MAX_BYTES"
CALL_SITE_MAX_FILE_BYTES_ENV_VAR = "SUDARSHAN_CALL_SITE_MAX_FILE_BYTES"
CALL_SITE_TIMEOUT_ENV_VAR = "SUDARSHAN_CALL_SITE_TIMEOUT_SECONDS"
SNAPSHOT_POLL_ENV_VAR = "SUDARSHAN_SNAPSHOT_POLL_SECONDS"
WORKER_HEARTBEAT_ENV_VAR = "SUDARSHAN_WORKER_HEARTBEAT_SECONDS"
SNAPSHOT_MAX_ATTEMPTS_ENV_VAR = "SUDARSHAN_SNAPSHOT_MAX_ATTEMPTS"

DEFAULT_SYFT_PATH = "syft"

# P1-9d, confirmed by Rudra 2026-12-16. Short enough that spec 02's "a push updates the
# twin within 2 minutes" has room to spare, long enough that an idle laptop is not
# issuing `SELECT … FOR UPDATE SKIP LOCKED` twenty times a second.
DEFAULT_POLL_SECONDS = 5.0

# Added to one snapshot's own worst case to get the liveness budget: process start,
# the SBOM diff, the row writes, and the slack that keeps a *working* twin from being
# reported stalled.
HEARTBEAT_MARGIN_SECONDS = 60.0


@dataclass(frozen=True)
class TwinConfig:
    """Everything the twin reads from its environment."""

    webhook_secret: str
    github_token: str | None
    syft_path: str
    snapshot_timeout_seconds: float
    snapshot_max_bytes: int
    call_site_max_file_bytes: int
    call_site_timeout_seconds: float
    snapshot_poll_seconds: float
    worker_heartbeat_seconds: float
    snapshot_max_attempts: int

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> TwinConfig:
        environ = os.environ if env is None else env
        snapshot_timeout = _positive_float(
            environ, SNAPSHOT_TIMEOUT_ENV_VAR, DEFAULT_TIMEOUT_SECONDS
        )
        call_site_timeout = _positive_float(
            environ, CALL_SITE_TIMEOUT_ENV_VAR, CALL_SITE_DEFAULT_TIMEOUT_SECONDS
        )
        return cls(
            # Empty string, not a default value: `verify_signature` fails *closed* on an
            # empty secret, so a missing variable rejects every delivery instead of
            # accepting every delivery.
            webhook_secret=environ.get(WEBHOOK_SECRET_ENV_VAR, ""),
            github_token=environ.get(GITHUB_TOKEN_ENV_VAR) or None,
            syft_path=environ.get(SYFT_PATH_ENV_VAR) or DEFAULT_SYFT_PATH,
            snapshot_timeout_seconds=snapshot_timeout,
            snapshot_max_bytes=int(
                _positive_float(environ, SNAPSHOT_MAX_BYTES_ENV_VAR, DEFAULT_MAX_BYTES)
            ),
            call_site_max_file_bytes=int(
                _positive_float(
                    environ,
                    CALL_SITE_MAX_FILE_BYTES_ENV_VAR,
                    CALL_SITE_DEFAULT_MAX_FILE_BYTES,
                )
            ),
            call_site_timeout_seconds=call_site_timeout,
            snapshot_poll_seconds=_positive_float(
                environ, SNAPSHOT_POLL_ENV_VAR, DEFAULT_POLL_SECONDS
            ),
            # Derived, not a constant: a deployment that raises the clone timeout for a
            # monorepo would otherwise have its worker reported stalled by its own
            # healthcheck for the extra minutes (P1-9d, Rudra's liveness condition).
            worker_heartbeat_seconds=_positive_float(
                environ,
                WORKER_HEARTBEAT_ENV_VAR,
                snapshot_timeout + call_site_timeout + HEARTBEAT_MARGIN_SECONDS,
            ),
            snapshot_max_attempts=int(
                _positive_float(
                    environ, SNAPSHOT_MAX_ATTEMPTS_ENV_VAR, DEFAULT_MAX_ATTEMPTS
                )
            ),
        )


def _positive_float(env: Mapping[str, str], name: str, default: float) -> float:
    raw = env.get(name)
    if raw is None or raw == "":
        return default
    try:
        value = float(raw)
    except ValueError:
        raise ValueError(f"{name}={raw!r} is not a number") from None
    if value <= 0:
        raise ValueError(f"{name}={raw!r} must be greater than zero")
    return value
