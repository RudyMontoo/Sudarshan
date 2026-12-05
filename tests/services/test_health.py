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
