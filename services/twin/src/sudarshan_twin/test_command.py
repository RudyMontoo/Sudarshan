"""DT-9 — test-command detection: Makefile, pytest signals, npm scripts.

Only ever *detects and returns a string*; nothing here imports `subprocess` or runs
anything found in the repo — the returned string is what Fix Forge later runs
(FF-4), not something this module tries itself.

Priority when more than one signal is present in the same repo (a monorepo can have
all three at the root) is Rudra's call, made in the P1-9 task log §7: Makefile wins
over a pytest signal, which wins over `package.json`. A Makefile target is the most
explicit, hand-written answer to "how do I test this repo"; the other two are
ecosystem defaults.

All three detectors read files that are untrusted repo content, so each follows
`call_sites.py`'s contract: a file over `MAX_FILE_BYTES`, or one that fails to parse,
yields "no signal" from that detector alone, never an exception.
"""

from __future__ import annotations

import json
import logging
import re
import tomllib
from pathlib import Path

logger = logging.getLogger(__name__)

MAX_FILE_BYTES = (
    2_000_000  # same untrusted-content cap as call_sites.DEFAULT_MAX_FILE_BYTES
)

# A real Makefile *rule* line for a target literally named `test`: the target name is
# the first thing on the line, so a `.PHONY: test` declaration (starts with
# `.PHONY`) and a `# test: ...` comment (starts with `#`) never match this — neither
# is anchored at `test` itself. `(?!=)` excludes `test := …` / `test ::= …` variable
# assignments, which use a colon but are not a rule.
MAKE_TEST_TARGET = re.compile(r"^test\s*:(?!=)")

# npm's own placeholder, written by `npm init` into every fresh `package.json`. It is
# syntactically a `scripts.test` entry but was never meant to be run, so it is not
# "detected" (DT-9's edge case, Rudra's addition to the P1-9 plan).
NPM_NO_TEST_SPECIFIED = 'echo "Error: no test specified" && exit 1'


def _read_capped(path: Path, *, max_file_bytes: int) -> str | None:
    if not path.is_file():
        return None
    try:
        size = path.stat().st_size
    except OSError:
        return None
    if size > max_file_bytes:
        logger.info(
            "skipping %s: %d bytes is over the %d-byte test-command-detection cap",
            path,
            size,
            max_file_bytes,
        )
        return None
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _makefile_has_test_target(root: Path, *, max_file_bytes: int) -> bool:
    text = _read_capped(root / "Makefile", max_file_bytes=max_file_bytes)
    if text is None:
        return False
    return any(MAKE_TEST_TARGET.match(line) for line in text.splitlines())


def _pytest_ini_present(root: Path) -> bool:
    return (root / "pytest.ini").is_file()


def _pyproject_has_pytest(root: Path, *, max_file_bytes: int) -> bool:
    """`[tool.pytest]` or `[tool.pytest.ini_options]` — both land `"pytest"` as a key
    of the `tool` table, so one membership test covers both forms (Rudra's addition)."""
    text = _read_capped(root / "pyproject.toml", max_file_bytes=max_file_bytes)
    if text is None:
        return False
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        logger.info("skipping malformed pyproject.toml for test-command detection")
        return False
    tool = data.get("tool")
    return isinstance(tool, dict) and "pytest" in tool


def _package_json_test_script(root: Path, *, max_file_bytes: int) -> bool:
    text = _read_capped(root / "package.json", max_file_bytes=max_file_bytes)
    if text is None:
        return False
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        logger.info("skipping malformed package.json for test-command detection")
        return False
    if not isinstance(data, dict):
        return False
    scripts = data.get("scripts")
    if not isinstance(scripts, dict):
        return False
    script = scripts.get("test")
    if not isinstance(script, str) or not script.strip():
        return False
    return NPM_NO_TEST_SPECIFIED not in script


def detect_test_command(
    root: Path, *, max_file_bytes: int = MAX_FILE_BYTES
) -> str | None:
    """DT-9: the command Fix Forge should run for this repo, or `None` if nothing at
    the root signals one. Never executes anything; see the module docstring."""
    if _makefile_has_test_target(root, max_file_bytes=max_file_bytes):
        return "make test"
    if _pytest_ini_present(root) or _pyproject_has_pytest(
        root, max_file_bytes=max_file_bytes
    ):
        return "pytest"
    if _package_json_test_script(root, max_file_bytes=max_file_bytes):
        return "npm test"
    return None
