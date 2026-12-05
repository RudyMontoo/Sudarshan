"""Shared facts about the workspace layout, used by the Phase 0 tests (F0-1, F0-2)."""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent

# The 8 ENCORE parts plus Filters, exactly as frozen in CLAUDE.md
# and docs/RULEBOOK.md §2.
EXPECTED_SERVICES: tuple[str, ...] = (
    "sensor_mesh",
    "twin",
    "filters",
    "context",
    "reasoner",
    "forge",
    "shield",
    "ops",
    "delivery",
)


def discovered_services() -> tuple[str, ...]:
    """Service folders that actually exist under `services/`, sorted."""
    services_dir = REPO_ROOT / "services"
    if not services_dir.is_dir():
        return ()
    return tuple(
        sorted(
            p.name for p in services_dir.iterdir() if (p / "pyproject.toml").is_file()
        )
    )


def distribution_name(service: str) -> str:
    return "encore-" + service.replace("_", "-")


def module_name(service: str) -> str:
    return "encore_" + service


def read_pyproject(path: Path) -> dict[str, Any]:
    with path.open("rb") as handle:
        return tomllib.load(handle)
