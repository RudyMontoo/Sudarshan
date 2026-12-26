"""CR-5 / DT-11 for a whole repo: many files cleaned with few Gitleaks runs (PROP-027).

Gitleaks is faked with the shape v8.30.1 emits, as in `test_secret_scan.py`. The real
program is asked in `test_clean_files_integration.py`.
"""

from __future__ import annotations

import json
import re
import subprocess
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from sudarshan_shield.clean_files import MAX_LINE_BYTES, clean_files
from sudarshan_shield.secret_scan import (
    _FILE_NAMES,
    MAX_BYTES,
    REDACTED,
    Gitleaks,
    SecretScanFailed,
    _remove,
)

from tests._support import fake_secret

SECRET = fake_secret("repo-one")
OTHER = fake_secret("repo-two")
WEAK = fake_secret("repo-weak")
# Everyday words, joined at run time so that no scanner reads this file as a password.
WORD, SHORT = "post" + "gres", "num" + "py"
CANARY = re.compile("gh" + "p_[0-9a-f]{36}")
MARKER = "-----BEGIN RSA PRIVATE " + "KEY-----"


class FakeGitleaks:
    """Reports the canaries and `secrets` in every file under the working directory."""

    def __init__(
        self,
        *secrets: str,
        rule: str = "generic-api-key",
        skip: Callable[[str, str], bool] = lambda text, token: False,
        code: int | None = None,
    ) -> None:
        self.secrets, self.rule, self.skip, self.code = secrets, rule, skip, code
        self.seen: list[dict[str, str]] = []

    def __call__(
        self, command: list[str], **kwargs: Any
    ) -> subprocess.CompletedProcess[bytes]:
        root = Path(kwargs["cwd"])
        files = {
            path.relative_to(root).as_posix(): path.read_bytes().decode()
            for path in sorted(root.rglob("*"))
            if path.is_file()
        }
        self.seen.append(files)
        report = [
            {"RuleID": rule, "Secret": found, "File": name}
            for name, text in files.items()
            for found, rule in [
                *(
                    (t, "canary")
                    for t in CANARY.findall(text)
                    if not self.skip(text, t)
                ),
                *((s, self.rule) for s in self.secrets if s in text),
            ]
        ]
        code = self.code if self.code is not None else (42 if report else 0)
        return subprocess.CompletedProcess(command, code, json.dumps(report).encode())


class NextToAName(FakeGitleaks):
    """Reports `value` only where a telling name stands before it, as the real rule."""

    def __init__(self, value: str) -> None:
        super().__init__()
        self.value = value

    def __call__(
        self, command: list[str], **kwargs: Any
    ) -> subprocess.CompletedProcess[bytes]:
        report = json.loads(super().__call__(command, **kwargs).stdout)
        report += [
            {"RuleID": "generic-api-key", "Secret": self.value, "File": name}
            for name, text in self.seen[-1].items()
            if f"api_key = '{self.value}'" in text
        ]
        return subprocess.CompletedProcess(command, 42, json.dumps(report).encode())


def test_dt11_clean_files_come_back_unchanged_from_one_run() -> None:
    run = FakeGitleaks()
    files = {f"src/f{n}.py": f"x = {n}\n" for n in range(200)}
    cleaned = clean_files(files, Gitleaks(run=run))
    assert cleaned.files == files
    assert cleaned.left_out == {}
    assert len(run.seen) == 2  # the names, and the files


def test_dt11_only_the_file_with_the_secret_changes() -> None:
    files = {"a.py": "a = 1\n", "b.py": f"k = '{SECRET}'\nz = 2\n", "c.py": "c = 3\n"}
    scanner = Gitleaks(run=FakeGitleaks(SECRET))
    cleaned = clean_files(files, scanner)
    assert cleaned.files == {**files, "b.py": f"k = '{REDACTED}'\nz = 2\n"}
    assert cleaned.left_out == {}
    assert scanner.counts["context"] == 1


def test_dt11_the_scan_uses_every_kind_of_file_name_and_never_the_real_one() -> None:
    run = FakeGitleaks()
    clean_files({"node_modules/x/yarn.lock": "x\n"}, Gitleaks(run=run))
    assert {Path(name).name for name in run.seen[1]} == set(_FILE_NAMES)
    assert not any("node_modules" in name or "yarn" in name for name in run.seen[1])


def test_dt11_every_two_files_have_a_canary_between_them() -> None:
    run = FakeGitleaks()
    clean_files({"a": "AAA\n", "b": "BBB\n", "c": "CCC\n"}, Gitleaks(run=run))
    for text in run.seen[1].values():
        parts = CANARY.split(text)
        assert [p.strip() for p in parts] == ["", "AAA", "BBB", "CCC", ""]


def test_dt11_no_scanned_file_is_longer_than_gitleaks_reads_in_one_piece() -> None:
    run = FakeGitleaks()
    clean_files({f"f{n}": "word \n" * 3000 for n in range(12)}, Gitleaks(run=run))
    assert all(len(t.encode()) < 100_000 for files in run.seen for t in files.values())


@pytest.mark.parametrize("name", _FILE_NAMES)
def test_dt11_files_not_proven_read_are_not_stored(name: str) -> None:
    """A canary missing under one name only: that kind of rule did not run."""

    class Skipping(FakeGitleaks):
        def __call__(self, command: list[str], **kwargs: Any) -> Any:
            done = super().__call__(command, **kwargs)
            report = [
                item
                for item in json.loads(done.stdout)
                if not (Path(item["File"]).name == name and self.bad(item))
            ]
            return subprocess.CompletedProcess(command, 42, json.dumps(report).encode())

        def bad(self, item: dict[str, str]) -> bool:
            return "UNREADABLE" in self.seen[-1][item["File"]]

    files = {"bad.bin": "UNREADABLE\n", "good.py": "x = 1\n"}
    cleaned = clean_files(files, Gitleaks(run=Skipping()))
    assert cleaned.files == {"good.py": "x = 1\n"}
    assert cleaned.left_out == {"bad.bin": "not-scanned"}


@pytest.mark.parametrize("code", [0, 1, 2])
def test_dt11_a_failed_scan_gives_nothing(code: int) -> None:
    with pytest.raises(SecretScanFailed):
        clean_files({"a.py": "x\n"}, Gitleaks(run=FakeGitleaks(code=code)))


def test_dt11_a_missing_program_gives_nothing(tmp_path: Path) -> None:
    with pytest.raises(SecretScanFailed):
        clean_files({"a": "x\n"}, Gitleaks(gitleaks_path=str(tmp_path / "none")))


def test_dt11_a_file_with_a_key_marker_is_left_out_whole() -> None:
    files = {"key.txt": f"{MARKER}\nabc\n", "a.py": "x\n"}
    cleaned = clean_files(files, Gitleaks(run=FakeGitleaks()))
    assert cleaned.files == {"a.py": "x\n"}
    assert cleaned.left_out == {"key.txt": "private-key"}


def test_dt11_a_long_file_is_read_to_its_end_and_cleaned_whole() -> None:
    lines = [f"line {n}" for n in range(20_000)]
    lines[9_000], lines[-1] = f"k = '{SECRET}'", f"k = '{OTHER}'"
    text = "\n".join(lines)
    assert len(text) > 3 * MAX_BYTES
    cleaned = clean_files({"a.py": text}, Gitleaks(run=FakeGitleaks(SECRET, OTHER)))
    assert cleaned.files == {
        "a.py": text.replace(SECRET, REDACTED).replace(OTHER, REDACTED)
    }


def test_dt11_a_secret_over_two_lines_is_found_wherever_a_long_file_is_cut() -> None:
    """The pieces of a long file overlap, so no pair of lines is ever apart."""
    run = FakeGitleaks()
    lines = [f"filler {n:06}" for n in range(12_000)]
    text = "\n".join(lines)
    clean_files({"a.py": text}, Gitleaks(run=run))
    joined = [
        part
        for name, scanned in run.seen[1].items()
        if name.endswith("/text.txt")
        for part in CANARY.split(scanned)
    ]
    assert all(
        any(f"{one}\n{two}" in part for part in joined)
        for one, two in zip(lines, lines[1:], strict=False)
    )


def test_dt11_a_line_too_long_to_scan_leaves_the_file_out() -> None:
    files = {"bundle.js": "x" * (MAX_LINE_BYTES + 1), "a.js": "x" * MAX_LINE_BYTES}
    cleaned = clean_files(files, Gitleaks(run=FakeGitleaks()))
    assert cleaned.left_out == {"bundle.js": "line-too-long"}
    assert list(cleaned.files) == ["a.js"]


def test_dt11_a_repo_full_of_findings_cannot_hold_the_scan_up() -> None:
    """Files that need care and were not reached are left out, never stored unread."""
    run = FakeGitleaks(SECRET)
    files = {f"f{n}": f"{n} '{SECRET}'\n" for n in range(9)}
    cleaned = clean_files(
        files, Gitleaks(run=run), care_seconds=5, now=lambda: float(len(run.seen))
    )
    assert "f0" in cleaned.files
    assert all(SECRET not in text for text in cleaned.files.values())
    assert cleaned.left_out["f8"] == "too-slow"


def test_dt11_one_long_file_cannot_run_past_the_limit() -> None:
    run = FakeGitleaks(SECRET)
    text = "a = 1\n" * 1_000_000 + SECRET
    cleaned = clean_files(
        {"a.sql": text},
        Gitleaks(run=run),
        care_seconds=1,
        now=lambda: float(len(run.seen)),
    )
    assert cleaned.left_out == {"a.sql": "too-slow"}


def test_dt11_the_pieces_of_a_long_file_share_runs() -> None:
    run = FakeGitleaks(SECRET)
    clean_files({"a.sql": "a = 1\n" * 200_000 + SECRET}, Gitleaks(run=run))
    # The names, the group, the careful scan, and the one that finds nothing more.
    assert len(run.seen) == 4


def test_dt11_a_secret_only_seen_decoded_leaves_the_file_out() -> None:
    class Decoding(FakeGitleaks):
        def __call__(self, command: list[str], **kwargs: Any) -> Any:
            done = super().__call__(command, **kwargs)
            report = json.loads(done.stdout)
            report += [
                {"RuleID": "x", "Secret": SECRET, "File": name}
                for name, text in self.seen[-1].items()
                if "ENCODED" in text
            ]
            return subprocess.CompletedProcess(command, 42, json.dumps(report).encode())

    cleaned = clean_files({"a.py": "ENCODED\n"}, Gitleaks(run=Decoding()))
    assert cleaned.left_out == {"a.py": "encoded-secret"}


def test_dt11_no_files_need_no_scan() -> None:
    run = FakeGitleaks()
    assert clean_files({}, Gitleaks(run=run)).files == {}
    assert run.seen == []


def test_dt11_the_result_does_not_show_code_when_printed() -> None:
    cleaned = clean_files({"a.py": "hello\n"}, Gitleaks(run=FakeGitleaks()))
    assert "hello" not in repr(cleaned)


# -------------------------------------------------- found by the review of 2026-12-26


def test_dt11_the_overlap_is_never_only_a_short_line() -> None:
    """A long line before the cut used to leave only a blank line as overlap."""
    run = FakeGitleaks()
    before = "a = 1\n" * 6_660 + "b" * 5_000 + "api_key ="
    text = before + "\n\n" + f"'{'c' * 60}'" + "\nd = 1" * 9_000
    clean_files({"a.py": text}, Gitleaks(run=run))
    assert any(f"api_key =\n\n'{'c' * 60}'" in t for t in run.seen[1].values())


@pytest.mark.parametrize("broken", ["timeout", "exit", "report"])
def test_dt11_a_scanner_that_breaks_later_gives_nothing(broken: str) -> None:
    class Breaking(FakeGitleaks):
        def __call__(self, command: list[str], **kwargs: Any) -> Any:
            done = super().__call__(command, **kwargs)
            if len(self.seen) == 1:
                return done
            if broken == "timeout":
                raise subprocess.TimeoutExpired(command, 1)
            code, out = (1, b"[]") if broken == "exit" else (42, b"not json")
            return subprocess.CompletedProcess(command, code, out)

    # The first run is for the names, so the break comes with the files or after them.
    with pytest.raises(SecretScanFailed):
        clean_files({"a.py": SECRET, "b.py": "x\n"}, Gitleaks(run=Breaking(SECRET)))


def test_dt11_the_terraform_rule_costs_other_files_nothing() -> None:
    run = FakeGitleaks(WEAK, rule="hashicorp-tf-password")
    files = {f"f{n}.py": f"password = '{WEAK}'\n" for n in range(50)}
    cleaned = clean_files(files, Gitleaks(run=run))
    assert cleaned.files == files
    assert len(run.seen) == 2


@pytest.mark.parametrize("name", ["x.tf", "x.hcl", "prod.tfvars"])
def test_dt11_the_terraform_rule_still_counts_in_terraform_files(name: str) -> None:
    run = FakeGitleaks(WEAK, rule="hashicorp-tf-password")
    cleaned = clean_files({name: f"password = '{WEAK}'\n"}, Gitleaks(run=run))
    assert cleaned.files == {name: f"password = '{REDACTED}'\n"}


def test_dt11_a_secret_in_a_file_name_is_never_returned() -> None:
    files = {f"d/{SECRET}.txt": "hello\n", "a\nb.py": "y\n", "ok.py": "x\n"}
    cleaned = clean_files(files, Gitleaks(run=FakeGitleaks(SECRET)))
    assert cleaned.files == {"a\nb.py": "y\n", "ok.py": "x\n"}
    assert cleaned.left_out == {f"d/{REDACTED}.txt": "secret-name"}


def test_dt11_a_secret_found_in_one_file_is_removed_from_all() -> None:
    """Without a telling name beside it, Gitleaks does not see the second one."""

    files = {"docs/b.md": f"use {SECRET} here\n", "a.py": f"api_key = '{SECRET}'\n"}
    cleaned = clean_files(files, Gitleaks(run=NextToAName(SECRET)))
    assert cleaned.files == {
        "docs/b.md": f"use {REDACTED} here\n",
        "a.py": f"api_key = '{REDACTED}'\n",
    }


def test_dt11_a_weak_terraform_word_is_not_removed_everywhere() -> None:
    run = FakeGitleaks(WORD, rule="hashicorp-tf-password")
    files = {"x.tf": f"password = '{WORD}'\n", "a.py": f"import {WORD}\n"}
    cleaned = clean_files(files, Gitleaks(run=run))
    assert cleaned.files["a.py"] == files["a.py"]


def test_dt11_a_short_value_is_not_removed_everywhere() -> None:
    """Removing a word like this one from a whole repo would ruin its code."""
    files = {"a.ini": f"api_key = '{SHORT}'\n", "a.py": f"import {SHORT}\n"}
    cleaned = clean_files(files, Gitleaks(run=NextToAName(SHORT)))
    assert cleaned.files == {
        "a.ini": f"api_key = '{REDACTED}'\n",
        "a.py": files["a.py"],
    }


def test_cr5_many_copies_of_a_secret_are_removed_in_one_go() -> None:
    text = f"{{'k': '{SECRET}'}}\n" * 60_000
    started = time.monotonic()
    cleaned, places = _remove(text, {SECRET})
    assert time.monotonic() - started < 5
    assert (places, cleaned) == (60_000, text.replace(SECRET, REDACTED))
