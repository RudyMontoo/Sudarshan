"""F0-6 — GitHub Actions: `make check`, Gitleaks, Trivy per image, security review.

These tests read the workflow YAML rather than run it, so they catch the failures that
are expensive to find on a real PR: an unpinned action, a service that nobody scans, a
job holding more permission than it needs, or a trusted-author gate that lets a fork in.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest

from tests._support import EXPECTED_SERVICES, REPO_ROOT, load_yaml

WORKFLOW_DIR = REPO_ROOT / ".github" / "workflows"

CHECKS = WORKFLOW_DIR / "checks.yml"
SECRET_SCAN = WORKFLOW_DIR / "secret-scan.yml"
IMAGES = WORKFLOW_DIR / "images.yml"
SECURITY_REVIEW = WORKFLOW_DIR / "security-review.yml"

ALL_WORKFLOWS = (CHECKS, SECRET_SCAN, IMAGES, SECURITY_REVIEW)

# `uses: owner/repo@ref`, capturing the ref.
USES = re.compile(r"^\s*-?\s*uses:\s*([^@\s]+)@(\S+)", re.MULTILINE)
SHA = re.compile(r"^[0-9a-f]{40}$")


def workflow(path: Path) -> dict[str, Any]:
    return load_yaml(path)


def jobs(path: Path) -> dict[str, Any]:
    found: Any = workflow(path).get("jobs", {})
    assert isinstance(found, dict), f"{path.name} has no jobs"
    return {str(name): dict(spec) for name, spec in found.items()}


def triggers(path: Path) -> dict[str, Any]:
    """The `on:` block.

    PyYAML implements YAML 1.1, where a bare `on` is the boolean `True`, so the key is
    looked up both ways rather than assuming which one this parser produced.
    """
    raw: dict[Any, Any] = dict(workflow(path))
    block: Any = raw.get("on", raw.get(True))
    assert isinstance(block, dict), f"{path.name} has no mapping `on:` block"
    return dict(block)


def all_steps(path: Path) -> list[dict[str, Any]]:
    collected: list[dict[str, Any]] = []
    for spec in jobs(path).values():
        for step in spec.get("steps", []):
            collected.append(dict(step))
    return collected


def run_commands(path: Path) -> str:
    return "\n".join(str(step.get("run", "")) for step in all_steps(path))


# ------------------------------------------------------------------- the four workflows


@pytest.mark.parametrize("path", ALL_WORKFLOWS, ids=lambda p: p.name)
def test_f0_6_each_required_workflow_exists_and_parses(path: Path) -> None:
    assert path.is_file(), f"{path.name} is missing"
    assert jobs(path), f"{path.name} declares no jobs"


@pytest.mark.parametrize("path", ALL_WORKFLOWS, ids=lambda p: p.name)
def test_f0_6_every_workflow_runs_on_pull_requests(path: Path) -> None:
    """F0-6 says "every PR" for all four checks."""
    assert "pull_request" in triggers(path)


# ------------------------------------------------------------------- pinning and scope


@pytest.mark.parametrize("path", ALL_WORKFLOWS, ids=lambda p: p.name)
def test_f0_6_every_action_is_pinned_to_a_commit_sha(path: Path) -> None:
    """A moving tag is a supply-chain hole (docs/THREAT_MODEL.md LLM03).

    Whoever can move the tag can change what runs against this repo's token.
    """
    found = USES.findall(path.read_text(encoding="utf-8"))
    assert found, f"{path.name} uses no actions"
    for action, ref in found:
        assert SHA.match(ref), (
            f"{path.name}: {action}@{ref} is not a 40-char commit SHA"
        )


@pytest.mark.parametrize("path", ALL_WORKFLOWS, ids=lambda p: p.name)
def test_f0_6_every_pinned_action_records_its_version_in_a_comment(path: Path) -> None:
    """A bare SHA is unreadable; the comment is how a human knows what moved."""
    for line in path.read_text(encoding="utf-8").splitlines():
        if "uses:" in line and "@" in line:
            assert "#" in line.split("@", 1)[1], f"{path.name}: {line.strip()}"


@pytest.mark.parametrize("path", ALL_WORKFLOWS, ids=lambda p: p.name)
def test_f0_6_workflow_permissions_are_declared_and_contents_is_read_only(
    path: Path,
) -> None:
    """No workflow may write to the repo. THREAT_MODEL's elevation-of-privilege row."""
    permissions = workflow(path).get("permissions")
    assert isinstance(permissions, dict), f"{path.name} declares no permissions block"
    assert permissions.get("contents") == "read"


@pytest.mark.parametrize("path", ALL_WORKFLOWS, ids=lambda p: p.name)
def test_f0_6_no_workflow_grants_write_beyond_pull_request_comments(path: Path) -> None:
    permissions: dict[str, Any] = dict(workflow(path).get("permissions", {}))
    writable = {key for key, value in permissions.items() if value == "write"}
    assert writable <= {"pull-requests"}, f"{path.name} grants write to {writable}"


# ------------------------------------------------------------------------ `make check`


def test_f0_6_checks_workflow_runs_make_check() -> None:
    assert "make check" in run_commands(CHECKS)


def test_f0_6_checks_workflow_installs_from_the_lockfile() -> None:
    """`--locked` is what stops a dependency reaching main without its lockfile pin."""
    assert "uv sync --locked" in run_commands(CHECKS)


def test_f0_6_checks_workflow_uses_the_same_uv_version_as_the_dockerfiles() -> None:
    """CI and the images must agree, or "it passed in CI" stops meaning anything."""
    setup = next(
        step for step in all_steps(CHECKS) if "setup-uv" in str(step.get("uses", ""))
    )
    pinned = str(setup["with"]["version"])
    dockerfile = (REPO_ROOT / "services" / "filters" / "Dockerfile").read_text(
        encoding="utf-8"
    )
    assert f"uv:{pinned}" in dockerfile


# --------------------------------------------------------------------------- Gitleaks


def test_f0_6_secret_scan_uses_gitleaks() -> None:
    assert any(
        "gitleaks" in str(step.get("uses", "")) for step in all_steps(SECRET_SCAN)
    )


def test_f0_6_secret_scan_fetches_full_history() -> None:
    """A secret added then deleted is still in the history, and still leaked."""
    checkout = next(
        step
        for step in all_steps(SECRET_SCAN)
        if "checkout" in str(step.get("uses", ""))
    )
    assert checkout["with"]["fetch-depth"] == 0


# ------------------------------------------------------------------------------ Trivy


def test_f0_6_trivy_scans_every_service_image() -> None:
    """F0-6 says "each service image", so the matrix must cover all nine folders."""
    matrix = jobs(IMAGES)["trivy"]["strategy"]["matrix"]
    assert sorted(str(name) for name in matrix["service"]) == sorted(EXPECTED_SERVICES)


def test_f0_6_trivy_matrix_does_not_stop_at_the_first_bad_image() -> None:
    assert jobs(IMAGES)["trivy"]["strategy"]["fail-fast"] is False


def test_f0_6_trivy_builds_each_image_from_its_own_dockerfile() -> None:
    commands = run_commands(IMAGES)
    assert "services/${{ matrix.service }}/Dockerfile" in commands


def test_f0_6_trivy_fails_the_build_on_a_fixable_high_or_critical() -> None:
    """A scan that cannot fail is a report, not a gate."""
    scan = next(
        step
        for step in all_steps(IMAGES)
        if "trivy-action" in str(step.get("uses", ""))
    )
    assert str(scan["with"]["exit-code"]) == "1"
    assert set(str(scan["with"]["severity"]).split(",")) == {"CRITICAL", "HIGH"}
    assert str(scan["with"]["scan-type"]) == "image"


def test_f0_6_trivy_ignore_file_is_scoped_to_the_twin_leg_only() -> None:
    """PROP-015: the twin image's two upstream-unfixed x/net CVEs get a time-boxed
    ignore file; every other service still fails on any fixable CRITICAL/HIGH.
    """
    scan = next(
        step
        for step in all_steps(IMAGES)
        if "trivy-action" in str(step.get("uses", ""))
    )
    trivyignores = str(scan["with"]["trivyignores"])
    assert trivyignores == (
        "${{ matrix.service == 'twin' && 'services/twin/.trivyignore' || '' }}"
    )


# ---------------------------------------------------------------------- security review


def test_f0_6_security_review_runs_only_on_branches_in_this_repo() -> None:
    """A fork PR must not reach the job that holds the API key."""
    condition = str(jobs(SECURITY_REVIEW)["review"]["if"])
    assert "github.event.pull_request.head.repo.full_name == github.repository" in (
        " ".join(condition.split())
    )


def test_f0_6_security_review_is_limited_to_trusted_author_associations() -> None:
    condition = " ".join(str(jobs(SECURITY_REVIEW)["review"]["if"]).split())
    assert "author_association" in condition
    for trusted in ("OWNER", "MEMBER", "COLLABORATOR"):
        assert trusted in condition
    for untrusted in ("CONTRIBUTOR", "FIRST_TIMER", "NONE", "MANNEQUIN"):
        assert f'"{untrusted}"' not in condition


def test_f0_6_security_review_skips_cleanly_when_no_api_key_is_configured() -> None:
    """Spending money needs a key; a missing key must not redden every PR."""
    review = jobs(SECURITY_REVIEW)["review"]
    assert "CLAUDE_API_KEY" in review["env"]
    guarded = [
        step
        for step in review["steps"]
        if "claude-code-security-review" in str(step.get("uses", ""))
    ]
    assert guarded, "the security review step is missing"
    assert str(guarded[0]["if"]).strip() == "env.CLAUDE_API_KEY != ''"


def test_f0_6_security_review_may_comment_on_the_pull_request() -> None:
    assert workflow(SECURITY_REVIEW)["permissions"]["pull-requests"] == "write"


def test_f0_6_no_workflow_hardcodes_a_secret() -> None:
    """Every secret must arrive through the `secrets` context, never as a literal."""
    for path in ALL_WORKFLOWS:
        text = path.read_text(encoding="utf-8")
        for marker in ("sk-ant-", "ghp_", "github_pat_"):
            assert marker not in text, f"{path.name} contains a literal {marker} token"
