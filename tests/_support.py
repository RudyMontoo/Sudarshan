"""Shared facts about the workspace layout, used by the Phase 0 tests (F0-1 … F0-3)."""

from __future__ import annotations

import hashlib
import tomllib
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
COMPOSE_PATH = REPO_ROOT / "docker-compose.yml"
PROMETHEUS_CONFIG_PATH = REPO_ROOT / "deploy" / "prometheus" / "prometheus.yml"

# The 8 Sudarshan parts plus Filters, exactly as frozen in CLAUDE.md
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
    return "sudarshan-" + service.replace("_", "-")


def module_name(service: str) -> str:
    return "sudarshan_" + service


def read_pyproject(path: Path) -> dict[str, Any]:
    with path.open("rb") as handle:
        return tomllib.load(handle)


def compose_service_name(service: str) -> str:
    """Compose/DNS name of a service folder: `sensor_mesh` → `sensor-mesh`.

    Hyphens, because a compose service name is also the hostname other containers
    resolve, and underscores are not valid in a hostname (RFC 1123).
    """
    return service.replace("_", "-")


def load_yaml(path: Path) -> dict[str, Any]:
    """Parse a YAML file. A `${VAR:-default}` stays the plain string compose sees."""
    with path.open("r", encoding="utf-8") as handle:
        loaded: Any = yaml.safe_load(handle)
    if not isinstance(loaded, dict):
        raise AssertionError(f"{path} does not contain a YAML mapping")
    return dict(loaded)


def load_compose() -> dict[str, Any]:
    """`docker-compose.yml` as parsed YAML (F0-3)."""
    return load_yaml(COMPOSE_PATH)


def compose_services() -> dict[str, dict[str, Any]]:
    """The `services:` block of `docker-compose.yml`, keyed by compose service name."""
    services: Any = load_compose().get("services", {})
    if not isinstance(services, dict):
        raise AssertionError("docker-compose.yml has no `services:` mapping")
    return {str(name): dict(spec) for name, spec in services.items()}


def published_host_ports(spec: dict[str, Any]) -> tuple[int, ...]:
    """Host ports a service publishes, from short (`"8001:8000"`) or long syntax."""
    ports: Any = spec.get("ports", [])
    found: list[int] = []
    for entry in ports:
        if isinstance(entry, dict):
            found.append(int(entry["published"]))
            continue
        text = str(entry)
        if ":" not in text:
            raise AssertionError(
                f"port {text!r} takes a random host port; P0-2 fixes every one"
            )
        found.append(int(text.rsplit(":", 2)[-2]))
    return tuple(found)


def fake_secret(label: str = "value") -> str:
    """A stand-in for a credential, built at run time and never written as a literal.

    Secret scanners match on *shape*, not on whether a value is real: a fixture
    spelled `ghp_…` or `SECRET_KEY = "…"` fails Gitleaks and GitGuardian exactly as
    a live credential would, and the repo then carries either a red PR or an `allow`
    comment that teaches the next reader a hardcoded credential is fine here. P1-1
    hit this twice, once on an env-var *name* (`generic-api-key`, entropy 3.59).

    So tests ask for a value instead of spelling one. It is derived from `label`, so
    it is stable across runs (a test can assert on it) and distinct per label, while
    the source file contains nothing a scanner can match.
    """
    return hashlib.sha256(f"sudarshan-test-secret-{label}".encode()).hexdigest()[:24]
