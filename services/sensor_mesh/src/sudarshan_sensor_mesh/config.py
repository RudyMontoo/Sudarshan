"""Sensor Mesh configuration (spec 01 §Config), env-overridable.

    SUDARSHAN_SOURCES              enabled collectors, comma-separated
    SUDARSHAN_POLL_SECONDS_<SOURCE>  override one collector's schedule
    SUDARSHAN_EPSS_CRITICAL=0.5    SM-7's critical-lane EPSS threshold
    SUDARSHAN_GITHUB_TOKEN         read-only, from the secret store

Values are validated when they are read, and a bad value raises rather than falling back
to the default: a typo'd `SUDARSHAN_POLL_SECONDS_OSV=5m` that silently polls every 5
minutes instead of every 5 seconds is the kind of thing nobody notices for a month.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import timedelta

SOURCES_ENV_VAR = "SUDARSHAN_SOURCES"
POLL_SECONDS_PREFIX = "SUDARSHAN_POLL_SECONDS_"
EPSS_CRITICAL_ENV_VAR = "SUDARSHAN_EPSS_CRITICAL"
GITHUB_TOKEN_ENV_VAR = "SUDARSHAN_GITHUB_TOKEN"
# Not named by §Config. OSV publishes far more ecosystems than the six
# `PackageSubject.ecosystem` models, and each one is a separate multi-megabyte download,
# so which dumps to read has to be configurable. Follows the `SUDARSHAN_BROKERS` (P0-4)
# and `SUDARSHAN_S3_*` (P1-1) precedent for a variable a part needs and no spec lists.
# Recorded in `logs/work/2026-12-09_P1-2.md` §7 D1.
OSV_ECOSYSTEMS_ENV_VAR = "SUDARSHAN_OSV_ECOSYSTEMS"

# SM-1's v1 list. P1-2 … P1-4 implement them; until then an enabled name simply has no
# collector registered against it.
DEFAULT_SOURCES: tuple[str, ...] = ("osv", "ghsa", "cisa_kev")
DEFAULT_EPSS_CRITICAL = 0.5


@dataclass(frozen=True)
class SensorMeshConfig:
    """Resolved configuration for the Sensor Mesh."""

    sources: tuple[str, ...]
    epss_critical: float
    github_token: str | None
    osv_ecosystems: tuple[str, ...]
    env: Mapping[str, str]

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> SensorMeshConfig:
        environ: Mapping[str, str] = os.environ if env is None else env

        raw_sources = environ.get(SOURCES_ENV_VAR)
        if raw_sources is None:
            sources = DEFAULT_SOURCES
        else:
            # An explicitly empty list means "ingest nothing", which is a real choice —
            # not a reason to fall back to every source.
            sources = tuple(
                part.strip() for part in raw_sources.split(",") if part.strip()
            )

        return cls(
            sources=sources,
            epss_critical=_epss_critical(environ),
            github_token=environ.get(GITHUB_TOKEN_ENV_VAR) or None,
            osv_ecosystems=_osv_ecosystems(environ),
            env=environ,
        )

    def poll_interval(self, source: str, *, default: timedelta) -> timedelta:
        """`default` is the collector's own `schedule`; the var only overrides it."""
        var = f"{POLL_SECONDS_PREFIX}{source.upper()}"
        raw = self.env.get(var)
        if raw is None:
            return default
        try:
            seconds = float(raw)
        except ValueError:
            raise ValueError(f"{var}={raw!r} is not a number of seconds") from None
        if seconds <= 0:
            raise ValueError(f"{var}={raw!r} must be greater than zero")
        return timedelta(seconds=seconds)

    def __repr__(self) -> str:
        """Never print the token (RULEBOOK §3c) — a config object ends up in logs."""
        token = "'***'" if self.github_token else None
        return (
            f"SensorMeshConfig(sources={self.sources!r}, "
            f"epss_critical={self.epss_critical!r}, github_token={token})"
        )

    __str__ = __repr__


def _osv_ecosystems(environ: Mapping[str, str]) -> tuple[str, ...]:
    """Which OSV dumps to read, defaulting to every ecosystem the twin models.

    An unknown name is refused rather than skipped: a typo'd value such as
    `SUDARSHAN_OSV_ECOSYSTEMS=pypi` (OSV spells it `PyPI`) would 404 on every poll, and
    a 404 reads as
    "nothing changed today".
    """
    from sudarshan_sensor_mesh.collectors.osv import DEFAULT_ECOSYSTEMS, OSV_ECOSYSTEMS

    raw = environ.get(OSV_ECOSYSTEMS_ENV_VAR)
    if raw is None:
        return DEFAULT_ECOSYSTEMS
    names = tuple(part.strip() for part in raw.split(",") if part.strip())
    unknown = [name for name in names if name not in OSV_ECOSYSTEMS]
    if unknown:
        raise ValueError(
            f"{OSV_ECOSYSTEMS_ENV_VAR}={raw!r} names ecosystems Sudarshan does not "
            f"model: {', '.join(unknown)}. Known: {', '.join(OSV_ECOSYSTEMS)}"
        )
    return names


def _epss_critical(environ: Mapping[str, str]) -> float:
    raw = environ.get(EPSS_CRITICAL_ENV_VAR)
    if raw is None:
        return DEFAULT_EPSS_CRITICAL
    try:
        value = float(raw)
    except ValueError:
        raise ValueError(f"{EPSS_CRITICAL_ENV_VAR}={raw!r} is not a number") from None
    if not 0.0 <= value <= 1.0:
        raise ValueError(
            f"{EPSS_CRITICAL_ENV_VAR}={raw!r} must be a probability between 0 and 1"
        )
    return value
