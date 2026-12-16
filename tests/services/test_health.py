"""F0-2 — each service: FastAPI app with /healthz, /readyz, a Dockerfile, a test."""

from __future__ import annotations

import importlib

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from tests._support import (
    EXPECTED_SERVICES,
    REPO_ROOT,
    discovered_services,
    module_name,
)


def service_app(service: str) -> FastAPI:
    app = importlib.import_module(f"{module_name(service)}.app").app
    assert isinstance(app, FastAPI)
    return app


@pytest.mark.parametrize("service", EXPECTED_SERVICES)
def test_f0_2_healthz_returns_200(service: str) -> None:
    with TestClient(service_app(service)) as client:
        response = client.get("/healthz")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "service": service}


@pytest.mark.parametrize("service", EXPECTED_SERVICES)
def test_f0_2_readyz_returns_200(service: str) -> None:
    with TestClient(service_app(service)) as client:
        response = client.get("/readyz")
    assert response.status_code == 200
    assert response.json() == {"status": "ready", "service": service}


@pytest.mark.parametrize("service", EXPECTED_SERVICES)
def test_f0_2_dockerfile_uses_a_slim_base_and_a_non_root_user(service: str) -> None:
    dockerfile = REPO_ROOT / "services" / service / "Dockerfile"
    assert dockerfile.is_file()
    lines = [line.strip() for line in dockerfile.read_text().splitlines()]

    from_lines = [line for line in lines if line.startswith("FROM ")]
    assert from_lines, "Dockerfile has no FROM"
    assert all("-slim" in line for line in from_lines), from_lines

    user_lines = [line for line in lines if line.startswith("USER ")]
    assert user_lines, "Dockerfile never drops privileges with USER"
    assert user_lines[-1].split()[1] not in {"root", "0"}, user_lines[-1]


def test_f0_2_every_service_on_disk_is_covered_by_these_tests() -> None:
    """Spec 00 edge case: the check fails if any service lacks a test."""
    assert discovered_services() == tuple(sorted(EXPECTED_SERVICES))


# ------------------------------------------------------ image hardening (F0-6 CI fix)
# The Trivy gate in `.github/workflows/images.yml` went red on all nine images because
# build tools rode into the runtime stage. These tests pin the fix in place so a
# regression fails `make check` long before it fails CI.


def dockerfile_text(service: str) -> str:
    return (REPO_ROOT / "services" / service / "Dockerfile").read_text(encoding="utf-8")


def runtime_stage(service: str) -> str:
    """Everything from the final `FROM` onward: what actually ships."""
    text = dockerfile_text(service)
    starts = [
        index
        for index, line in enumerate(text.splitlines())
        if line.startswith("FROM ")
    ]
    assert len(starts) >= 2, (
        f"{service}: expected a multi-stage build, got {len(starts)}"
    )
    return "\n".join(text.splitlines()[starts[-1] :])


@pytest.mark.parametrize("service", EXPECTED_SERVICES)
def test_f0_6_dockerfile_is_multi_stage(service: str) -> None:
    stages = [
        line
        for line in dockerfile_text(service).splitlines()
        if line.startswith("FROM ")
    ]
    assert len(stages) == 2, stages


@pytest.mark.parametrize("service", EXPECTED_SERVICES)
def test_f0_6_runtime_stage_ships_no_uv(service: str) -> None:
    """`uv`/`uvx` are Rust binaries vendoring `zip`, `quinn-proto` and `rustls-webpki`.

    Twelve fixable CRITICAL/HIGH findings came from them, including CVE-2026-115905.
    They build the venv; they have no business in the runtime image.
    """
    assert "ghcr.io/astral-sh/uv" in dockerfile_text(service), "the builder needs uv"
    assert "ghcr.io/astral-sh/uv" not in runtime_stage(service)


@pytest.mark.parametrize("service", EXPECTED_SERVICES)
def test_f0_6_runtime_stage_removes_pip(service: str) -> None:
    """pip vendors msgpack, urllib3 and setuptools — five more findings, and unused."""
    runtime = runtime_stage(service)
    assert "import pip" in runtime, (
        f"{service}: no pip-removal guard in the runtime stage"
    )


@pytest.mark.parametrize("service", EXPECTED_SERVICES)
def test_f0_6_dockerfile_pins_its_base_image_by_digest(service: str) -> None:
    """`.claude/rules/k8s.md` asks for digest pins; a floating tag also moves CVEs."""
    from_lines = [
        line
        for line in dockerfile_text(service).splitlines()
        if line.startswith("FROM ")
    ]
    for line in from_lines:
        assert "@sha256:" in line, line


@pytest.mark.parametrize("service", EXPECTED_SERVICES)
def test_f0_6_runtime_stage_applies_base_security_updates(service: str) -> None:
    """The digest freezes the starting point; the upgrade is what patches openssl."""
    assert "apt-get upgrade" in runtime_stage(service)


def test_f0_6_every_service_pins_the_same_base_digest() -> None:
    """Nine images drifting apart would mean nine different CVE profiles."""
    digests = set()
    for service in EXPECTED_SERVICES:
        for line in dockerfile_text(service).splitlines():
            if line.startswith("FROM ") and "@sha256:" in line:
                digests.add(line.split("@sha256:")[1].split()[0])
    assert len(digests) == 1, f"services disagree on the base digest: {digests}"


# ------------------------------------------------- P1-9d · the optional liveness hook
# The twin's drain loop needs a `/healthz` that answers for the loop (P1-9d). It arrives
# as an optional argument so the other eight services keep Phase 0's meaning exactly:
# "a service whose database is down is not ready, but it is alive".


def test_f0_2_healthz_ignores_liveness_by_default() -> None:
    from sudarshan_common.service import create_app

    with TestClient(create_app("example")) as client:
        assert client.get("/healthz").status_code == 200


def test_p1_9d_healthz_consults_liveness_when_one_is_given() -> None:
    from sudarshan_common.service import create_app

    app = create_app("example", liveness=lambda: False)
    with TestClient(app) as client:
        response = client.get("/healthz")

    assert response.status_code == 503
    assert response.json() == {"status": "stalled", "service": "example"}


def test_p1_9d_liveness_and_readiness_are_independent() -> None:
    from sudarshan_common.service import create_app

    app = create_app("example", readiness=lambda: False, liveness=lambda: True)
    with TestClient(app) as client:
        assert client.get("/healthz").status_code == 200
        assert client.get("/readyz").status_code == 503
