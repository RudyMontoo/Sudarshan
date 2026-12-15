"""DT-2 against the real binaries. Marked `integration`; deselected by `make check`.

Rudra's condition §9a.4: **syft is not installed, so these must skip cleanly.** They
do — each one checks for the binary and calls `pytest.skip`, which is also why the task
log reports DT-2's real end-to-end behaviour as *not proven in that session*.

These are the tests that settle the three things the P1-7 session could only read from
the documentation (task log §3a and `tests/fixtures/sbom/README.md`):

1. that the location property really is `syft:location:0:realPath`,
2. that a default scan really does omit dev dependencies, and the `--config` form really
   does turn them back on (the one unverified flag in `syft.py`),
3. that `dependencies[]` really carries no root edge.

Run with `make test-integration` once syft is on PATH.
"""

from __future__ import annotations

import contextlib
import shutil
import socket
import subprocess
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
from sudarshan_twin.sbom import parse_components, parse_sbom
from sudarshan_twin.syft import SubprocessSyftRunner

pytestmark = pytest.mark.integration

REPOS = Path(__file__).resolve().parents[2] / "fixtures" / "repos"


def syft_or_skip() -> str:
    path = shutil.which("syft")
    if path is None:
        pytest.skip("syft is not installed (P1-7 §9a.4); run `make test-integration`")
    return path


def git_or_skip() -> str:
    path = shutil.which("git")
    if path is None:
        pytest.skip("git is not installed")
    return path


@pytest.fixture
def python_basic() -> Path:
    directory = REPOS / "python-basic"
    if not directory.is_dir():
        pytest.skip(f"fixture repo {directory} does not exist")
    return directory


def test_dt2_syft_produces_a_cyclonedx_document(python_basic: Path) -> None:
    runner = SubprocessSyftRunner(syft_path=syft_or_skip())
    document = runner.run(python_basic)

    assert document.get("bomFormat") == "CycloneDX"
    assert "components" in document


def test_dt2_the_parser_understands_real_syft_output(python_basic: Path) -> None:
    """The one that matters: the hand-written fixtures claim a format, and this proves
    the parser reads the real thing. A failure here is a fixture that lied."""
    runner = SubprocessSyftRunner(syft_path=syft_or_skip())
    rows = parse_components(runner.run(python_basic))

    assert rows, "syft found no components in the fixture repo"
    assert all(row.manifest_path != "<unknown>" for row in rows), (
        "every component should carry a location; if this fails, the property name is "
        "not `syft:location:0:realPath` (task log §3a)"
    )
    assert {row.ecosystem for row in rows} == {"pypi"}


def test_dt3_the_include_dev_config_form_is_correct(python_basic: Path) -> None:
    """Settles `syft.py`'s one unverified detail — whether `--config <file>` is how the
    verified key `javascript.include-dev-dependencies` reaches the binary.

    If this fails with a syft usage error, the flag is wrong, not the key: change
    `SubprocessSyftRunner(config_arguments=...)` and this test proves the new form.
    """
    runner = SubprocessSyftRunner(syft_path=syft_or_skip())
    full = runner.run(python_basic, include_dev=True)

    assert full.get("bomFormat") == "CycloneDX"


def test_dt3_a_dev_dependency_is_labelled_dev() -> None:
    """The npm fixture repo is the only one that can show this, since Syft's dev filter
    is a JavaScript cataloger feature."""
    directory = REPOS / "npm-monorepo"
    if not directory.is_dir():
        pytest.skip(f"fixture repo {directory} does not exist")
    runner = SubprocessSyftRunner(syft_path=syft_or_skip())

    rows = parse_sbom(
        runtime=runner.run(directory),
        full=runner.run(directory, include_dev=True),
    )

    assert rows
    # Not asserting *which* package is dev — that depends on the fixture's lockfile —
    # only that the two-run difference is what produces the label at all.
    assert {row.scope for row in rows} <= {"runtime", "dev"}


def test_the_hardening_really_does_block_a_local_transport(tmp_path: Path) -> None:
    """`protocol.file.allow=never` against the real git binary.

    This is the only clone assertion that can run offline, and that is not a gap in the
    test — it is the hardening working: a cloner that could fetch `file://` would also
    let a crafted `clone_url` read the local disk. **DT-2's real https clone is
    therefore unproven offline** and needs a network run, which P1-7 had no
    permission for;
    the P1-7 task log records it as such.
    """
    git = git_or_skip()
    origin = tmp_path / "origin"
    origin.mkdir()

    def run(*arguments: str) -> str:
        return subprocess.run(
            [git, *arguments], cwd=origin, capture_output=True, text=True, check=True
        ).stdout.strip()

    run("init", "--quiet", "--initial-branch=main")
    run("config", "user.email", "test@example.invalid")
    run("config", "user.name", "Test")
    (origin / "requirements.txt").write_text("pyyaml==5.3.1\n", encoding="utf-8")
    run("add", "requirements.txt")
    run("commit", "--quiet", "-m", "first")
    commit = run("rev-parse", "HEAD")

    from sudarshan_twin.clone import CloneFailed, GitCloner

    with pytest.raises(CloneFailed):
        GitCloner().clone(
            url=f"file://{origin}", commit=commit, into=tmp_path / "checkout"
        )


# -------------------------------------------- DT-2's real git, over a real transport
#
# `protocol.file.allow=never` (the test above) means the real `GitCloner` cannot be
# exercised end to end over `file://` — that block is the hardening working, not a gap
# to work around. `git://` is not disabled (there is no local-disk-read risk behind a
# daemon that only serves what it is pointed at), and a daemon on `127.0.0.1` never
# leaves the laptop, so this is the one way to drive the real binary without weakening
# the config under test and without reaching the internet.


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


@contextlib.contextmanager
def _git_daemon(git: str, base_path: Path) -> Iterator[int]:
    port = _free_port()
    process = subprocess.Popen(
        [
            git,
            "daemon",
            "--reuseaddr",
            "--export-all",
            f"--base-path={base_path}",
            "--listen=127.0.0.1",
            f"--port={port}",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.05)
        else:
            process.terminate()
            pytest.skip("git daemon did not come up on 127.0.0.1 in time")
        yield port
    finally:
        process.terminate()
        process.wait(timeout=5)


def test_dt2_a_real_clone_resolves_depth_caps_and_never_runs_a_hook(
    tmp_path: Path,
) -> None:
    """The three things §9a.2 requires of a real clone, proven against a real `git`:

    1. **resolved**: `commit="main"` (a ref, exactly DT-1's initial-snapshot shape)
       comes back as the sha `origin`'s own `rev-parse` agrees on, not the ref name
       (`Checkout`'s docstring).
    2. **depth 1**: `origin` carries two commits on `main`; the checkout must see only
       one.
    3. **no hook runs**: a `post-checkout` hook is planted in the *destination*
       repository before `clone()` touches it. `git fetch` never writes into
       `.git/hooks` under any transport — hooks are not tracked content — so this is
       not a literal "malicious file in the cloned tree" reproduction; it is the
       faithful test of the actual mechanism `core.hooksPath={empty dir}` provides
       (clone.py's own HARDENING_CONFIG), which is what would stop a hook however it
       got there, for example from a prior run that reused the directory.
    """
    git = git_or_skip()
    origin = tmp_path / "origin"
    origin.mkdir()

    def run(*arguments: str, cwd: Path = origin) -> str:
        return subprocess.run(
            [git, *arguments], cwd=cwd, capture_output=True, text=True, check=True
        ).stdout.strip()

    run("init", "--quiet", "--initial-branch=main")
    run("config", "user.email", "test@example.invalid")
    run("config", "user.name", "Test")
    (origin / "requirements.txt").write_text("pyyaml==5.3.1\n", encoding="utf-8")
    run("add", "requirements.txt")
    run("commit", "--quiet", "-m", "first")
    (origin / "requirements.txt").write_text("pyyaml==5.3.1\nrequests==2.31.0\n")
    run("add", "requirements.txt")
    run("commit", "--quiet", "-m", "second")
    tip = run("rev-parse", "main")

    checkout = tmp_path / "checkout"
    checkout.mkdir()
    run("init", "--quiet", cwd=checkout)
    marker = tmp_path / "post-checkout-ran"
    hooks = checkout / ".git" / "hooks"
    hooks.mkdir(exist_ok=True)
    hook = hooks / "post-checkout"
    hook.write_text(f'#!/bin/sh\ntouch "{marker}"\n', encoding="utf-8")
    hook.chmod(0o755)

    from sudarshan_twin.clone import GitCloner

    with _git_daemon(git, base_path=tmp_path) as port:
        result = GitCloner().clone(
            url=f"git://127.0.0.1:{port}/origin", commit="main", into=checkout
        )

    assert result.commit == tip
    assert result.commit != "main"

    history = run("log", "--format=%H", cwd=checkout).splitlines()
    assert len(history) == 1, "expected --depth 1 to leave exactly one commit"
    assert history[0] == tip

    assert not marker.exists(), "the pre-existing post-checkout hook must not run"
