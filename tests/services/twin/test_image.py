"""P1-9d — the twin image carries what DT-2 actually shells out to.

`clone.py` runs `git` and `syft.py` runs `syft`. Neither was in the image: the worker
would have polled the queue and failed every snapshot at the first `git init`. These
tests fail `make check` long before a container does.

The shared image-hardening rules (multi-stage, no uv, no pip, digest-pinned base,
`USER` not root) stay in `tests/services/test_health.py` and cover this Dockerfile too.
"""

from __future__ import annotations

import re

from tests._support import REPO_ROOT

DOCKERFILE = REPO_ROOT / "services" / "twin" / "Dockerfile"
TRIVYIGNORE = REPO_ROOT / "services" / "twin" / ".trivyignore"

# `COPY --from=<image>@sha256:<64 hex>` — a version tag *and* the exact bytes.
DIGEST_PINNED_COPY = re.compile(
    r"COPY --from=(?P<image>[^\s@:]+)(?::(?P<tag>[\w][\w.\-]*))?@sha256:[0-9a-f]{64}"
)


def runtime_stage() -> str:
    text = DOCKERFILE.read_text(encoding="utf-8")
    lines = text.splitlines()
    starts = [index for index, line in enumerate(lines) if line.startswith("FROM ")]
    return "\n".join(lines[starts[-1] :])


def runtime_instructions() -> str:
    """The runtime stage with comments stripped.

    The ban on `curl`/`wget` is about what the build *runs*; a comment explaining why
    there is no `curl | sh` must not read as one.
    """
    return "\n".join(
        line
        for line in runtime_stage().splitlines()
        if not line.lstrip().startswith("#")
    )


def test_dt2_the_runtime_image_has_git() -> None:
    """`clone.py` is `git init` + `git fetch <sha>`; without the binary every snapshot
    fails with FileNotFoundError."""
    runtime = runtime_stage()
    assert re.search(r"apt-get install[^\n]*\bgit\b", runtime), runtime


def test_dt2_the_runtime_image_has_syft() -> None:
    """DT-2: `syft dir:. -o cyclonedx-json`."""
    assert "syft" in runtime_stage()


def test_p1_9d_syft_is_pinned_by_version_and_digest() -> None:
    """Rudra's condition (1): pin the exact version and verify its integrity, never
    pipe a download to a shell. A digest-pinned `COPY --from` is that check done by the
    container runtime — the same pattern this Dockerfile already uses for uv."""
    runtime = runtime_instructions()
    assert "curl" not in runtime and "wget" not in runtime, (
        "no download-and-run: fetch syft from a digest-pinned image instead"
    )
    syft_copies = [
        match
        for match in DIGEST_PINNED_COPY.finditer(runtime)
        if "syft" in match.group("image")
    ]
    assert syft_copies, (
        "syft must arrive via `COPY --from=<syft image>:<version>@sha256:<digest>`"
    )
    assert syft_copies[0].group("tag"), "pin a version tag next to the digest"


def test_p1_9d_the_api_and_the_worker_share_one_image() -> None:
    """One CMD stays the API's (compose overrides `command` for the worker), so there
    is one image to scan with Trivy and one to patch."""
    text = DOCKERFILE.read_text(encoding="utf-8")
    cmd_lines = [line for line in text.splitlines() if line.startswith("CMD ")]
    assert len(cmd_lines) == 1, cmd_lines
    assert "sudarshan_twin.app:app" in cmd_lines[0]


def test_p1_9d_git_runs_as_the_unprivileged_user() -> None:
    """Rudra's condition (2): the final stage still drops to uid 10001. A cloned repo
    is untrusted content (clone.py's docstring); root would make a git CVE far worse."""
    runtime = runtime_stage()
    user_lines = [line for line in runtime.splitlines() if line.startswith("USER ")]
    assert user_lines and user_lines[-1].split()[1] == "sudarshan", user_lines
    assert "--uid 10001" in runtime


def test_prop_015_trivyignore_holds_only_the_two_timeboxed_cves() -> None:
    """PROP-015: a named, time-boxed exception for the two upstream-unfixed
    `golang.org/x/net` CVEs, never a blanket or severity-wide ignore."""
    lines = [
        line
        for line in TRIVYIGNORE.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    assert len(lines) == 2, lines
    entries = dict(line.split() for line in lines)
    assert set(entries) == {"CVE-2026-97044", "CVE-2026-97047"}
    for exp in entries.values():
        assert exp == "exp:2027-01-01"
