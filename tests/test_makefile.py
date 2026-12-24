"""F0-4 — `Makefile` targets `check`, `test`, `eval`, `kind-up`, `deploy`, `compose-up`.

Every assertion here goes through `make` itself rather than the Makefile's text: a
target is proven by `make --dry-run` printing its recipe, so a renamed variable or a
missing prerequisite fails the test instead of passing a string match.
"""

from __future__ import annotations

import re
import subprocess
import sys
from functools import lru_cache

import pytest

from tests._support import EXPECTED_SERVICES, REPO_ROOT

MAKEFILE_PATH = REPO_ROOT / "Makefile"

# The six target names F0-4 names, verbatim.
REQUIRED_TARGETS: tuple[str, ...] = (
    "check",
    "test",
    "eval",
    "kind-up",
    "deploy",
    "compose-up",
)

# Targets whose real work belongs to a later roadmap task. Each must refuse loudly and
# name that task, so "exit 0 having done nothing" can never read as success.
UNIMPLEMENTED_TARGETS: dict[str, str] = {
    "kind-up": "P3-1",
    "deploy": "P3-1",
}

# `make check` is run unattended by the Stop hook in `.claude/settings.json`, so it must
# never reach for infrastructure: RULEBOOK §3b puts that behind a permission ask.
INFRA_COMMANDS: tuple[str, ...] = ("docker", "kind", "kubectl", "helm", "terraform")


def run_make(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["make", *args],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


@lru_cache(maxsize=1)
def declared_targets() -> tuple[str, ...]:
    """Every explicit target in the Makefile, in the order it is declared."""
    text = MAKEFILE_PATH.read_text(encoding="utf-8")
    names = re.findall(r"^([a-z][a-z0-9-]*):(?!=)", text, re.MULTILINE)
    return tuple(dict.fromkeys(names))


@lru_cache(maxsize=1)
def collected_test_ids() -> tuple[str, ...]:
    """Node ids pytest collects from `tests/`, for the "every service" edge case."""
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "--collect-only",
            "-q",
            "-p",
            "no:cacheprovider",
            "tests",
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, f"collection failed:\n{result.stdout}{result.stderr}"
    return tuple(line for line in result.stdout.splitlines() if "::" in line)


def test_f0_4_makefile_exists_at_the_repo_root() -> None:
    assert MAKEFILE_PATH.is_file()


@pytest.mark.parametrize("target", REQUIRED_TARGETS)
def test_f0_4_makefile_declares_every_required_target(target: str) -> None:
    assert target in declared_targets()


@pytest.mark.parametrize("target", REQUIRED_TARGETS)
def test_f0_4_every_required_target_parses_and_has_a_recipe(target: str) -> None:
    result = run_make("--dry-run", target)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip(), f"`make {target}` has no recipe"


def test_f0_4_check_runs_ruff_format_ruff_check_mypy_strict_and_pytest() -> None:
    printed = run_make("--dry-run", "check").stdout
    assert "ruff format --check" in printed
    assert "ruff check" in printed
    assert "mypy --strict" in printed
    assert "pytest" in printed


def test_f0_4_ruff_skips_no_python_file_of_ours() -> None:
    """An exclude without a slash matches at any depth: `evals` once hid a package."""
    listed = subprocess.run(
        [sys.executable, "-m", "ruff", "check", "--show-files", "."],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.splitlines()
    ours = {
        str(path)
        for folder in ("libs", "services", "tests")
        for path in (REPO_ROOT / folder).rglob("*.py")
        if not {".venv", "node_modules"} & set(path.parts)
    }
    assert ours - set(listed) == set()


@pytest.mark.parametrize("command", INFRA_COMMANDS)
def test_f0_4_check_starts_no_infrastructure(command: str) -> None:
    printed = run_make("--dry-run", "check").stdout
    assert not re.search(rf"\b{command}\b", printed), (
        f"`make check` would run {command}; the Stop hook runs check unattended"
    )


@pytest.mark.parametrize(("target", "task_id"), sorted(UNIMPLEMENTED_TARGETS.items()))
def test_f0_4_unimplemented_target_refuses_and_names_its_roadmap_task(
    target: str, task_id: str
) -> None:
    result = run_make(target)
    assert result.returncode != 0, f"`make {target}` must not claim success"
    assert task_id in result.stdout + result.stderr


def test_f0_4_default_goal_lists_the_targets_without_doing_work() -> None:
    result = run_make()
    assert result.returncode == 0, result.stderr
    for target in REQUIRED_TARGETS:
        assert target in result.stdout


@pytest.mark.parametrize("service", EXPECTED_SERVICES)
def test_f0_4_check_fails_if_a_service_lacks_a_test(service: str) -> None:
    """Spec-00 edge case: `make check` fails if any service lacks a test.

    `make check` runs pytest over `tests/`, so the guard is that pytest's own collection
    yields at least one test per service. A service added without a test fails here.
    """
    assert any(service in node_id for node_id in collected_test_ids())
