"""No test or log holds a password-like name beside a literal value (F0-6).

GitGuardian reads every commit of a PR and cannot be run here. It reported made-up
passwords on several PRs, and each time the commit had to be replaced. This catches the
shapes it reported, before the commit. Use `tests._support.fake_secret()` instead.

Not read: `logs/*.jsonl`. The hook that writes them redacts values and has its tests.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

from tests._support import fake_secret

ROOT = Path(__file__).parent.parent

# A value with a brace, a bracket or a `$` is filled in at run time. A backslash is left
# out too, so a value that is followed by an escaped line break still counts.
_LITERAL = r"""["']?\s{0,3}[=:]\s{0,3}\\?(["'])([^"'\s{}<>$*\\\[\]()]{5,})\\?\1"""
_PASSWORD = re.compile(r"(?i)passw(?:or)?d\w{0,12}" + _LITERAL)
# Everyday words stand beside these names in ordinary code, so only values with a digit.
_OTHER = re.compile(r"(?i)(?:secret|api_?key|token)\w{0,12}" + _LITERAL)


def lines_with_literals(text: str) -> list[int]:
    found = [match.start() for match in _PASSWORD.finditer(text)]
    found += [m.start() for m in _OTHER.finditer(text) if re.search(r"\d", m[2])]
    return sorted({text.count("\n", 0, at) + 1 for at in found})


def test_f0_6_no_test_or_log_holds_a_password_literal() -> None:
    listed = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"]
        + ["--", "tests", "logs"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split("\0")
    paths = [ROOT / name for name in listed if name and not name.endswith(".jsonl")]
    assert Path(__file__) in paths
    places = [
        f"{path.relative_to(ROOT)}:{line}"
        for path in paths
        if path.is_file()
        for line in lines_with_literals(path.read_text("utf-8", errors="replace"))
    ]
    # Only the places: the message ends up in CI logs.
    assert not places, f"use fake_secret() at {places}"


@pytest.mark.parametrize(
    "name", ["password", "admin_password", "PASSWD", "db_password"]
)
@pytest.mark.parametrize(
    "shape", ["{} = '{}'", '{}="{}"', '"{}": "{}"', "'{} = \"{}\"\\n'"]
)
def test_f0_6_the_shapes_gitguardian_reported_are_found(name: str, shape: str) -> None:
    for value in ("every" + "day", fake_secret("guard")):
        assert lines_with_literals("a = 1\n" + shape.format(name, value)) == [2]


def test_f0_6_a_value_made_at_run_time_is_fine() -> None:
    lines = [
        "password = fake_secret('a')",
        "f\"password = '{WEAK}'\"",
        "token = 'plain'",
    ]
    assert lines_with_literals("\n".join(lines)) == []
