"""DT-2 — the shallow clone, and the conditions Rudra set on it (task log §9a.1, §9a.2).

Every test here is offline: `GitCloner` is driven through an injected `run` callable, so
the assertions are about the command it *builds* and the errors it raises, not about
reaching github.com. The one test that really clones is `integration`-marked.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
from sudarshan_twin.clone import (
    Checkout,
    CloneFailed,
    CloneTooLarge,
    GitCloner,
    scrub,
)

from tests._support import fake_secret

TOKEN = fake_secret("github-token")
URL = "https://github.com/o/r"
COMMIT = "a" * 40
RESOLVED = "b" * 40


class RecordingRun:
    """Stands in for `subprocess.run`, remembering every command it was given."""

    def __init__(
        self,
        *,
        fail_on: str | None = None,
        stderr: str = "",
        size_bytes: int = 1024,
        resolved: str = RESOLVED,
    ) -> None:
        self.commands: list[list[str]] = []
        self.envs: list[dict[str, str]] = []
        self.timeouts: list[float | None] = []
        self._fail_on = fail_on
        self._stderr = stderr
        self.size_bytes = size_bytes
        self._resolved = resolved

    def __call__(
        self,
        command: list[str],
        *,
        cwd: Path | None = None,
        env: dict[str, str],
        timeout: float | None = None,
        capture_output: bool = False,
        text: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        self.commands.append(command)
        self.envs.append(env)
        self.timeouts.append(timeout)
        code = 1 if self._fail_on and self._fail_on in " ".join(command) else 0
        # `rev-parse HEAD` resolves whatever was checked out to a real object name
        # (test_clone_resolves_a_branch_name_to_the_checked_out_commit).
        stdout = self._resolved if "rev-parse" in command else ""
        return subprocess.CompletedProcess(
            command, code, stdout=stdout, stderr=self._stderr if code else ""
        )

    @property
    def flat(self) -> str:
        return " | ".join(" ".join(c) for c in self.commands)


def cloner(run: RecordingRun, **kwargs: object) -> GitCloner:
    return GitCloner(run=run, measure_size=lambda _: run.size_bytes, **kwargs)  # type: ignore[arg-type]


# ------------------------------------------------------- §9a.2 · how git is invoked


def test_dt2_the_clone_is_shallow_and_pulls_no_tags(tmp_path: Path) -> None:
    """Rudra's condition: `--depth 1 --no-tags`."""
    run = RecordingRun()
    cloner(run).clone(url=URL, commit=COMMIT, into=tmp_path)

    assert "--depth" in run.flat and "--no-tags" in run.flat
    fetch = next(c for c in run.commands if "fetch" in c)
    assert "--depth" in fetch
    assert fetch[fetch.index("--depth") + 1] == "1"
    assert "--no-tags" in fetch


def test_dt2_the_clone_is_at_the_commit_not_the_branch(tmp_path: Path) -> None:
    """DT-2 says "shallow clone **at commit**". Fetching the branch tip and hoping it is
    still the pushed commit is a race: another push during the queue wait would snapshot
    the wrong tree and store it under the right commit's name."""
    run = RecordingRun()
    cloner(run).clone(url=URL, commit=COMMIT, into=tmp_path)

    fetch = next(c for c in run.commands if "fetch" in c)
    assert COMMIT in fetch


def test_no_hook_from_the_cloned_repo_can_run(tmp_path: Path) -> None:
    """Rudra's condition: never run any script or hook from the cloned repo.

    `core.hooksPath` is pointed at an empty directory, so a repo shipping
    `.git/hooks/post-checkout` cannot execute during our checkout.
    """
    run = RecordingRun()
    cloner(run).clone(url=URL, commit=COMMIT, into=tmp_path)

    assert "core.hooksPath=" in run.flat


def test_submodules_are_never_initialised(tmp_path: Path) -> None:
    """A submodule is another repo's content and another fetch; `.gitmodules` is
    attacker-controlled in an untrusted repo."""
    run = RecordingRun()
    cloner(run).clone(url=URL, commit=COMMIT, into=tmp_path)

    # Asserted on the arguments, not on the flattened string: pytest names `tmp_path`
    # after the test, so the path itself contains "submodule" and a substring search
    # here would pass for the wrong reason.
    for command in run.commands:
        assert "--recurse-submodules" not in command
        assert "submodule" not in command


def test_the_ext_transport_is_disabled(tmp_path: Path) -> None:
    """`protocol.ext.allow=never`: git's `ext::` transport runs a shell command, and a
    URL is the one thing here that comes from outside."""
    run = RecordingRun()
    cloner(run).clone(url=URL, commit=COMMIT, into=tmp_path)

    assert "protocol.ext.allow=never" in run.flat


def test_git_never_prompts(tmp_path: Path) -> None:
    """A prompt in a background worker is a hang until the timeout, not a failure."""
    run = RecordingRun()
    cloner(run).clone(url=URL, commit=COMMIT, into=tmp_path)

    assert run.envs[0]["GIT_TERMINAL_PROMPT"] == "0"


def test_the_clone_is_time_capped(tmp_path: Path) -> None:
    """§Edge cases: "snapshot times out at 10 min". Every git call carries a timeout."""
    run = RecordingRun()
    cloner(run, timeout_seconds=30.0).clone(url=URL, commit=COMMIT, into=tmp_path)

    assert run.timeouts
    assert all(t is not None and t <= 30.0 for t in run.timeouts)


def test_a_clone_that_times_out_is_a_clone_failure(tmp_path: Path) -> None:
    def timing_out(command: list[str], **kwargs: object) -> object:
        raise subprocess.TimeoutExpired(command, 1.0)

    with pytest.raises(CloneFailed, match="timed out"):
        GitCloner(run=timing_out, measure_size=lambda _: 0).clone(  # type: ignore[arg-type]
            url=URL, commit=COMMIT, into=tmp_path
        )


# ----------------------------------------------------------- §9a.2 · the size cap


def test_a_repo_over_the_size_cap_is_refused(tmp_path: Path) -> None:
    """§Edge cases: "Huge repo (> 1 GB)". Checked after the fetch, because that is the
    first moment the size is knowable, and before the Syft run, which is the expensive
    part."""
    run = RecordingRun(size_bytes=2_000_000_000)
    with pytest.raises(CloneTooLarge, match="2000000000"):
        cloner(run, max_bytes=1_000_000_000).clone(
            url=URL, commit=COMMIT, into=tmp_path
        )


def test_a_repo_under_the_size_cap_is_fine(tmp_path: Path) -> None:
    run = RecordingRun(size_bytes=10)
    result = cloner(run, max_bytes=1_000_000_000).clone(
        url=URL, commit=COMMIT, into=tmp_path
    )
    assert result == Checkout(path=tmp_path, commit=RESOLVED)


def test_dt1_a_branch_name_is_resolved_to_the_checked_out_commit(
    tmp_path: Path,
) -> None:
    """DT-1's initial snapshot asks for `default_branch` ("main"), not a sha. Storing
    "main" as `repo.last_commit` would make every later idempotency check (DT-8) compare
    against a ref instead of a tree, so the clone must resolve it before returning."""
    run = RecordingRun(resolved=RESOLVED)
    result = cloner(run).clone(url=URL, commit="main", into=tmp_path)

    assert any("rev-parse" in c and "HEAD" in c for c in run.commands)
    assert result.commit == RESOLVED
    assert result.commit != "main"


# ------------------------------------------------------ §9a.1 · the token never leaks


def test_the_token_is_never_in_the_command_line(tmp_path: Path) -> None:
    """Rudra's condition: pass it via a credential/env mechanism, not in the URL —
    and not in argv either, which `ps` shows to every user on the box."""
    run = RecordingRun()
    cloner(run, token=TOKEN).clone(url=URL, commit=COMMIT, into=tmp_path)

    assert TOKEN not in run.flat


def test_the_token_is_never_in_the_clone_url(tmp_path: Path) -> None:
    run = RecordingRun()
    cloner(run, token=TOKEN).clone(url=URL, commit=COMMIT, into=tmp_path)

    for command in run.commands:
        for argument in command:
            assert "@github.com" not in argument


def test_the_token_reaches_git_through_the_environment(tmp_path: Path) -> None:
    """It has to get there somehow: an askpass helper reads it from the environment,
    which keeps it out of argv and out of `repo.url`."""
    run = RecordingRun()
    cloner(run, token=TOKEN).clone(url=URL, commit=COMMIT, into=tmp_path)

    assert any("GIT_ASKPASS" in env for env in run.envs)


def test_a_failing_clones_error_contains_no_token(tmp_path: Path) -> None:
    """Rudra's condition, stated as a test: "add a test that a failing clone's error
    message contains no token".

    git echoes the URL it tried in its own error output, so the scrub is not
    theoretical.
    """
    leaky = f"fatal: could not read Username for 'https://{TOKEN}@github.com'"
    run = RecordingRun(fail_on="fetch", stderr=leaky)

    with pytest.raises(CloneFailed) as caught:
        cloner(run, token=TOKEN).clone(url=URL, commit=COMMIT, into=tmp_path)

    message = str(caught.value)
    assert TOKEN not in message
    assert "<redacted>" in message


def test_no_token_configured_still_clones_public_repos(tmp_path: Path) -> None:
    """Q5: public HTTPS, token only when set."""
    run = RecordingRun()
    cloner(run, token=None).clone(url=URL, commit=COMMIT, into=tmp_path)

    assert not any("GIT_ASKPASS" in env for env in run.envs)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (f"https://{TOKEN}@github.com", "https://<redacted>@github.com"),
        (f"Authorization: Bearer {TOKEN}", "Authorization: Bearer <redacted>"),
        ("nothing to see", "nothing to see"),
    ],
)
def test_scrub_removes_the_token_wherever_it_appears(text: str, expected: str) -> None:
    assert scrub(text, TOKEN) == expected


def test_scrub_with_no_token_is_a_no_op() -> None:
    """Guards the empty-string trap: `"".join` style replacement of an empty needle
    would otherwise rewrite the whole message into `<redacted>`."""
    assert scrub("fatal: repository not found", None) == "fatal: repository not found"
    assert scrub("fatal: repository not found", "") == "fatal: repository not found"
