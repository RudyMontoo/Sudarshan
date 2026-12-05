"""F0-1 — uv workspace with `libs/sudarshan_common` and one package per service."""

from __future__ import annotations

import importlib

import pytest

from tests._support import (
    EXPECTED_SERVICES,
    REPO_ROOT,
    discovered_services,
    distribution_name,
    module_name,
    read_pyproject,
)

ROOT_PYPROJECT = read_pyproject(REPO_ROOT / "pyproject.toml")


def test_f0_1_workspace_declares_libs_and_services_as_members() -> None:
    uv_config = ROOT_PYPROJECT["tool"]["uv"]
    assert uv_config["workspace"]["members"] == ["libs/*", "services/*"]


def test_f0_1_services_on_disk_are_exactly_the_nine_frozen_parts() -> None:
    assert discovered_services() == tuple(sorted(EXPECTED_SERVICES))


def test_f0_1_sudarshan_common_is_a_workspace_library() -> None:
    pyproject = read_pyproject(
        REPO_ROOT / "libs" / "sudarshan_common" / "pyproject.toml"
    )
    assert pyproject["project"]["name"] == "sudarshan-common"
    assert (
        REPO_ROOT / "libs/sudarshan_common/src/sudarshan_common/__init__.py"
    ).is_file()


@pytest.mark.parametrize("service", EXPECTED_SERVICES)
def test_f0_1_service_package_is_named_and_laid_out_per_the_folder_map(
    service: str,
) -> None:
    pyproject = read_pyproject(REPO_ROOT / "services" / service / "pyproject.toml")
    assert pyproject["project"]["name"] == distribution_name(service)
    assert (
        REPO_ROOT / "services" / service / "src" / module_name(service) / "__init__.py"
    ).is_file()


@pytest.mark.parametrize("service", EXPECTED_SERVICES)
def test_f0_1_service_depends_on_sudarshan_common_from_the_workspace(
    service: str,
) -> None:
    pyproject = read_pyproject(REPO_ROOT / "services" / service / "pyproject.toml")
    dependencies = pyproject["project"]["dependencies"]
    assert any(
        dep.split("[")[0].split(">")[0].strip() == "sudarshan-common"
        for dep in dependencies
    )
    sources = pyproject["tool"]["uv"]["sources"]
    assert sources["sudarshan-common"] == {"workspace": True}


@pytest.mark.parametrize("service", EXPECTED_SERVICES)
def test_f0_1_service_module_is_importable_from_the_synced_venv(service: str) -> None:
    assert importlib.import_module(module_name(service)) is not None


def test_f0_1_sudarshan_common_is_importable_from_the_synced_venv() -> None:
    assert importlib.import_module("sudarshan_common") is not None
