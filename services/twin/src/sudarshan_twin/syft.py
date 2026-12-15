"""DT-2 — running Syft, behind a Protocol.

`syft dir:. -o cyclonedx-json` is the command DT-2 names. The Protocol exists so that
`snapshot.py` can be unit-tested against a recorded SBOM with no binary installed, which
is the arrangement Rudra approved for P1-7 (task log §9a.4): syft is **not** installed
in
this repo yet, so the only test that runs the real binary is `integration`-marked and
skips cleanly.

### The dev-dependency second run

Syft filters dev dependencies out by default and never labels them
(`if !a.cfg.IncludeDevDependencies && pkgMeta.Dev { continue }`), so DT-3's
`scope` can only be recovered by scanning twice and diffing — see `sbom.py`. The
verified
config key for the second run is **`javascript.include-dev-dependencies`**
(`cmd/syft/internal/options/javascript.go`, `mapstructure:"include-dev-dependencies"`).

**UNVERIFIED, and deliberately injected rather than hardcoded:** *how* that key is
handed to the binary. Syft's configuration documentation lives on its website, not in
the
repository, and this session could not reach it, so the `--config <file>` form below is
the one thing here not confirmed against a source. It is a constructor argument
(`config_arguments`) precisely so that being wrong costs a parameter and not a rewrite,
and `tests/services/twin/test_integration.py` is where a real binary settles it.
"""

from __future__ import annotations

import json
import subprocess
import tempfile
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, Protocol

CYCLONEDX_JSON = "cyclonedx-json"

# The verified config key (see the module docstring), written as the YAML Syft would
# read.
INCLUDE_DEV_DEPENDENCIES_YAML = "javascript:\n  include-dev-dependencies: true\n"


class SyftFailed(Exception):
    """Syft did not produce a usable SBOM."""


class SyftRunner(Protocol):
    """DT-2's SBOM step, as a seam.

    `include_dev=True` asks for the scan that keeps dev dependencies; see the module
    docstring for why two scans are needed at all.
    """

    def run(self, directory: Path, *, include_dev: bool = False) -> dict[str, Any]: ...


RunCommand = Callable[..., "subprocess.CompletedProcess[str]"]


class SubprocessSyftRunner:
    """`SyftRunner` over the `syft` binary."""

    def __init__(
        self,
        *,
        syft_path: str = "syft",
        run: RunCommand = subprocess.run,
        timeout_seconds: float = 600.0,
        config_arguments: Sequence[str] = ("--config",),
    ) -> None:
        self._syft = syft_path
        self._run = run
        self._timeout = timeout_seconds
        self._config_arguments = tuple(config_arguments)

    def _invoke(self, command: list[str]) -> str:
        try:
            completed = self._run(
                command, capture_output=True, text=True, timeout=self._timeout
            )
        except subprocess.TimeoutExpired as error:
            raise SyftFailed(
                f"syft timed out after {self._timeout:.0f}s (§Edge cases: a huge repo "
                "is marked stale rather than scanned forever)"
            ) from error
        except FileNotFoundError as error:
            raise SyftFailed(
                f"syft not found at {self._syft!r}; DT-2 needs it on PATH or "
                "SUDARSHAN_SYFT_PATH pointing at it"
            ) from error

        if completed.returncode != 0:
            stderr = (completed.stderr or "").strip()
            raise SyftFailed(f"syft failed ({completed.returncode}): {stderr}")
        return completed.stdout

    def run(self, directory: Path, *, include_dev: bool = False) -> dict[str, Any]:
        """The CycloneDX document for `directory`.

        `dir:` is explicit so Syft treats the argument as a directory and never as an
        image reference — a repo called `alpine` would otherwise be ambiguous.
        """
        command = [self._syft, f"dir:{directory}", "-o", CYCLONEDX_JSON]

        if include_dev:
            with tempfile.TemporaryDirectory() as workspace:
                config = Path(workspace) / "syft.yaml"
                config.write_text(INCLUDE_DEV_DEPENDENCIES_YAML, encoding="utf-8")
                stdout = self._invoke([*command, *self._config_arguments, str(config)])
        else:
            stdout = self._invoke(command)

        try:
            document = json.loads(stdout)
        except json.JSONDecodeError as error:
            raise SyftFailed(f"syft did not emit JSON: {error}") from error
        if not isinstance(document, dict):
            raise SyftFailed("syft did not emit a CycloneDX object")
        return document
