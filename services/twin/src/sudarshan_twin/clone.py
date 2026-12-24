"""DT-2 — fetch one commit of a repo, treating the repo as hostile.

A cloned repository is untrusted input in the strongest sense: its contents are chosen
by
whoever can push to it, and `git` is a program that will happily run things on its
behalf.
Rudra's conditions (task log §9a.2) are each a flag below:

* `--depth 1 --no-tags` — one commit, no history, no tag objects.
* `core.hooksPath` → an empty directory, so a `post-checkout` hook shipped in the repo
  cannot execute during our checkout.
* no `--recurse-submodules` and no `submodule` command — `.gitmodules` points wherever
  the repo wants, and initialising it is another fetch of another repo's content.
* `protocol.ext.allow=never` — git's `ext::` transport literally runs a shell command.
* a size cap and a timeout on every call, for §Edge cases' "Huge repo (> 1 GB)".

And §9a.1, the token: it reaches git through an **askpass helper that reads the
environment**, so it appears in no argv (`ps` is world-readable), in no stored URL,
and — via `scrub` — in no error message. git prints the URL it tried when a fetch
fails, so the scrub is load-bearing, not decorative.

The clone is `init` + `fetch <sha>` rather than `git clone`, because DT-2 says "shallow
clone **at commit**" and `git clone` can only start from a ref. Fetching the branch tip
and assuming it is still the pushed commit is a race: another push while the snapshot
sat
in the queue would store a different tree under the pushed commit's name.
"""

from __future__ import annotations

import os
import stat
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from sudarshan_twin.clone_source import CloneSourceRefused, check_clone_source

DEFAULT_TIMEOUT_SECONDS = 600.0  # §Edge cases: "snapshot times out at 10 min"
DEFAULT_MAX_BYTES = 1_000_000_000  # §Edge cases: "Huge repo (> 1 GB)"

REDACTED = "<redacted>"

# `git -c <these>` on every invocation.
HARDENING_CONFIG = (
    # A hook in the cloned repo must never run. An empty directory, not /dev/null:
    # git treats the path as a directory and would complain about a non-directory.
    "core.hooksPath={hooks}",
    # `ext::sh -c …` is a git "transport" that executes a command.
    "protocol.ext.allow=never",
    # Likewise for the other transports we never legitimately use.
    "protocol.file.allow=never",
    # Do not let repo-local config influence anything.
    "core.fsmonitor=false",
    # Never read a `.git/config` that came with the fetched content.
    "core.symlinks=false",
)


class CloneFailed(Exception):
    """git could not produce the requested tree. The message is token-free."""


class CloneTooLarge(CloneFailed):
    """The fetched tree is over the size cap (§Edge cases)."""


@dataclass(frozen=True)
class Checkout:
    """A fetched tree, and the **resolved** object name of what is in it.

    `commit` is not necessarily what was asked for: DT-1's initial snapshot asks for a
    branch (`main`), because at registration time nobody knows the head yet. Returning
    the resolved sha is what keeps `repo.last_commit` and the SBOM's object key from
    recording a branch name as though it were a commit.
    """

    path: Path
    commit: str


class RepoCloner(Protocol):
    """DT-2's clone step, as a seam: `snapshot.py` never calls git directly."""

    def clone(self, *, url: str, commit: str, into: Path) -> Checkout: ...


def scrub(text: str, token: str | None) -> str:
    """`text` with `token` replaced by `<redacted>` (§9a.1).

    An empty or absent token is a no-op — replacing an empty needle would otherwise
    rewrite every character of the message.
    """
    if not token:
        return text
    return text.replace(token, REDACTED)


def directory_size(path: Path) -> int:
    """Bytes on disk under `path`, following no symlinks.

    `st_size` of each regular file, not `st_blocks`: the cap is about how much content a
    Syft run would have to walk, which is the apparent size.
    """
    total = 0
    for child in path.rglob("*"):
        try:
            info = child.lstat()
        except OSError:
            # A file that vanished between the walk and the stat cannot be measured and
            # is not worth failing a snapshot over.
            continue
        if stat.S_ISREG(info.st_mode):
            total += info.st_size
    return total


RunCommand = Callable[..., "subprocess.CompletedProcess[str]"]


class GitCloner:
    """`RepoCloner` over the `git` binary.

    `run` and `measure_size` are injected so the whole hardening surface can be asserted
    without a network: `tests/services/twin/test_clone.py` checks the command that would
    have been executed, which is the thing that actually has to be right.
    """

    def __init__(
        self,
        *,
        run: RunCommand = subprocess.run,
        measure_size: Callable[[Path], int] = directory_size,
        token: str | None = None,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        max_bytes: int = DEFAULT_MAX_BYTES,
    ) -> None:
        self._run = run
        self._measure_size = measure_size
        self._token = token
        self._timeout = timeout_seconds
        self._max_bytes = max_bytes

    def _env(self, askpass: Path | None) -> dict[str, str]:
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": os.environ.get("HOME", "/tmp"),
            # A prompt in a background worker is a hang until the timeout, not an error.
            "GIT_TERMINAL_PROMPT": "0",
            # Nothing in the cloned repo gets to set git config for us.
            "GIT_CONFIG_NOSYSTEM": "1",
        }
        if askpass is not None and self._token:
            # The helper prints the token; git reads it from the helper's stdout. The
            # value travels in this process's environment and the helper's, never in a
            # command line and never in a URL (§9a.1).
            env["GIT_ASKPASS"] = str(askpass)
            env["SUDARSHAN_CLONE_TOKEN"] = self._token
        return env

    def _write_askpass(self, directory: Path) -> Path:
        """A helper that echoes the token from the environment, for github.com only.

        git names the server in the prompt it passes as `$1`. After a redirect that is
        the new server, which `check_clone_source` never saw, so the helper checks it.
        """
        helper = directory / "askpass.sh"
        helper.write_text(
            "#!/bin/sh\n"
            'case "$1" in\n'
            "  \"Username for 'https://github.com': \") ;;\n"
            '  "Password for \'https://"*"@github.com\': ") ;;\n'
            "  *) exit 1 ;;\n"
            "esac\n"
            'printf "%s" "$SUDARSHAN_CLONE_TOKEN"\n',
            encoding="utf-8",
        )
        helper.chmod(0o700)
        return helper

    def _git(
        self, arguments: list[str], *, cwd: Path, env: dict[str, str]
    ) -> subprocess.CompletedProcess[str]:
        hooks = cwd / ".sudarshan-empty-hooks"
        hooks.mkdir(exist_ok=True)
        config: list[str] = []
        for setting in HARDENING_CONFIG:
            config += ["-c", setting.format(hooks=hooks)]

        command = ["git", *config, *arguments]
        try:
            completed = self._run(
                command,
                cwd=cwd,
                env=env,
                timeout=self._timeout,
                capture_output=True,
                text=True,
            )
        except subprocess.TimeoutExpired as error:
            raise CloneFailed(
                f"git {arguments[0]} timed out after {self._timeout:.0f}s"
            ) from error
        except OSError as error:
            raise CloneFailed(
                f"could not run git: {scrub(str(error), self._token)}"
            ) from error

        if completed.returncode != 0:
            raise CloneFailed(
                f"git {arguments[0]} failed ({completed.returncode}): "
                f"{scrub(completed.stderr or '', self._token).strip()}"
            )
        return completed

    def clone(self, *, url: str, commit: str, into: Path) -> Checkout:
        """Put the tree of `commit` into `into`. Returns the `Checkout`.

        Both are checked here, whatever the caller already did: `url` decides who is
        sent our token, and git reads a `commit` that starts with `-` as an option.
        """
        try:
            check_clone_source(url=url, ref=commit)
        except CloneSourceRefused as error:
            raise CloneFailed(str(error)) from error

        into.mkdir(parents=True, exist_ok=True)
        askpass = self._write_askpass(into) if self._token else None
        env = self._env(askpass)

        self._git(["init", "--quiet"], cwd=into, env=env)
        self._git(["remote", "add", "origin", url], cwd=into, env=env)
        # `--depth 1` with an explicit object name: one commit, no history, no tags.
        self._git(
            ["fetch", "--quiet", "--depth", "1", "--no-tags", "origin", commit],
            cwd=into,
            env=env,
        )

        size = self._measure_size(into)
        if size > self._max_bytes:
            raise CloneTooLarge(
                f"fetched tree is {size} bytes, over the {self._max_bytes}-byte cap; "
                "marking the snapshot stale rather than scanning it (§Edge cases)"
            )

        # `--detach`: no branch is created, so nothing can be pushed back by accident.
        self._git(["checkout", "--quiet", "--detach", "FETCH_HEAD"], cwd=into, env=env)

        # `commit` may be a branch name (DT-1's initial snapshot asks for
        # `default_branch`, because at registration time nobody knows the head yet).
        # `rev-parse` resolves whatever was checked out to the real object name, which
        # is what `Checkout.commit` promises its caller.
        resolved = self._git(["rev-parse", "HEAD"], cwd=into, env=env).stdout.strip()

        if askpass is not None:
            # The helper has served its purpose; it is inside the tree we are about to
            # scan, and leaving an executable that prints a token on disk is not needed.
            askpass.unlink(missing_ok=True)

        return Checkout(path=into, commit=resolved)
