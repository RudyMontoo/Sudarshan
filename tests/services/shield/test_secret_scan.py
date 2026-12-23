"""CR-5 and GS-3 — secrets are redacted from context and refused in patches.

Gitleaks is an external program, so it is faked here with the JSON shape v8.30.1 really
emits. `test_integration.py` runs the real binary.

Two things matter as much as finding a secret: a scanner that fails must never look like
a clean result, and no error may carry the text it was scanning.
"""

from __future__ import annotations

import json
import os
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from sudarshan_shield.secret_scan import REDACTED, Gitleaks, SecretScanFailed

from tests._support import fake_secret

SECRET = fake_secret("shield-one")
OTHER = fake_secret("shield-two")


def finding(
    secret: str,
    *,
    rule: str = "generic-api-key",
    start: int = 1,
    end: int | None = None,
) -> dict[str, Any]:
    return {
        "RuleID": rule,
        "Secret": secret,
        # The scan sends one extra line first, so Gitleaks counts from there.
        "StartLine": start + 1,
        "EndLine": (end or start) + 1,
    }


class FakeGitleaks:
    """Stands in for `subprocess.run`: reports each known secret still in the input."""

    def __init__(self, *findings: dict[str, Any], always: bool = False) -> None:
        self.findings = findings
        self.always = always
        self.commands: list[list[str]] = []
        self.kwargs: list[dict[str, Any]] = []
        self.cwd_contents: list[list[str]] = []

    def __call__(
        self, command: list[str], **kwargs: Any
    ) -> subprocess.CompletedProcess[bytes]:
        self.commands.append(command)
        self.kwargs.append(kwargs)
        self.cwd_contents.append(os.listdir(kwargs["cwd"]))
        text = kwargs["input"].decode()
        hits = [f for f in self.findings if self.always or f["Secret"] in text]
        code = int(command[command.index("--exit-code") + 1]) if hits else 0
        return subprocess.CompletedProcess(
            command, code, json.dumps(hits).encode(), b""
        )


def completed(code: int, stdout: bytes) -> Callable[..., Any]:
    def run(command: list[str], **_: Any) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(command, code, stdout, SECRET.encode())

    return run


# ------------------------------------------------------------------- CR-5: redaction


def test_cr5_text_without_secrets_is_returned_unchanged() -> None:
    scanner = Gitleaks(run=FakeGitleaks())
    assert scanner.redact("x = 1\r\ny = 2\n") == "x = 1\r\ny = 2\n"
    assert scanner.counts["context"] == 0


def test_cr5_every_copy_of_every_secret_is_redacted_and_counted() -> None:
    scanner = Gitleaks(run=FakeGitleaks(finding(SECRET), finding(OTHER, start=2)))
    text = f"a = {SECRET}\nb = {OTHER}\nc = {SECRET}\n"

    assert scanner.redact(text) == f"a = {REDACTED}\nb = {REDACTED}\nc = {REDACTED}\n"
    assert scanner.counts["context"] == 2


def test_cr5_a_secret_containing_another_is_fully_removed() -> None:
    longer = SECRET + "tail"
    scanner = Gitleaks(run=FakeGitleaks(finding(SECRET), finding(longer)))
    assert scanner.redact(f"k = {longer}") == f"k = {REDACTED}"


def test_cr5_a_multi_line_secret_keeps_the_line_numbers() -> None:
    """GS-5 checks every cited `file:line`, so redaction must not move later lines."""
    block = f"BEGIN\n{SECRET}\n{OTHER}\nEND"
    scanner = Gitleaks(run=FakeGitleaks(finding(block, start=2, end=5)))

    redacted = scanner.redact(f"first\n{block}\nlast")

    assert redacted.split("\n")[0] == "first"
    assert redacted.split("\n")[5] == "last"
    assert SECRET not in redacted
    assert OTHER not in redacted


def test_cr5_a_decoded_secret_costs_its_whole_line() -> None:
    """Gitleaks also decodes base64: the value it reports may not be in the text."""

    calls = FakeGitleaks(finding(SECRET, start=2), always=True)

    def once(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        if calls.commands:
            return subprocess.CompletedProcess(command, 0, b"[]", b"")
        return calls(command, **kwargs)

    scanner = Gitleaks(run=once)
    assert scanner.redact("one\nencoded\nthree") == f"one\n{REDACTED}\nthree"


def test_cr5_text_that_still_has_a_secret_after_redaction_is_refused() -> None:
    scanner = Gitleaks(run=FakeGitleaks(finding(SECRET), always=True))
    with pytest.raises(SecretScanFailed):
        scanner.redact(f"k = {SECRET}")


# --------------------------------------------------------------------- GS-3: patches


def test_gs3_a_patch_with_a_secret_reports_the_rules_that_fired() -> None:
    scanner = Gitleaks(
        run=FakeGitleaks(finding(SECRET, rule="b"), finding(OTHER, rule="a"))
    )
    assert scanner.scan_patch(f"+k = {SECRET}\n+j = {OTHER}\n") == ["a", "b"]
    assert scanner.counts["patch"] == 2


def test_gs3_a_clean_patch_reports_nothing() -> None:
    scanner = Gitleaks(run=FakeGitleaks())
    assert scanner.scan_patch("-requests==2.30.0\n+requests==2.31.0\n") == []
    assert scanner.counts["patch"] == 0


# ------------------------------------------------- GS-3: scanned text has no say in it


def test_gs3_the_scanned_repo_cannot_switch_the_scanner_off(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GITLEAKS_CONFIG", "/tmp/evil.toml")
    monkeypatch.setenv("GITLEAKS_CONFIG_TOML", "[allowlist]")
    fake = FakeGitleaks()

    Gitleaks(run=fake).redact("text")

    assert "--ignore-gitleaks-allow" in fake.commands[0]
    assert fake.cwd_contents == [[]]
    assert not [name for name in fake.kwargs[0]["env"] if name.startswith("GITLEAKS")]


def test_gs3_the_text_is_sent_on_stdin_not_on_the_command_line() -> None:
    fake = FakeGitleaks(finding(SECRET))
    Gitleaks(run=fake).redact(SECRET)
    assert all(SECRET not in part for command in fake.commands for part in command)
    assert fake.kwargs[0]["input"] == b"\n" + SECRET.encode()


def test_gs3_text_cannot_pass_itself_off_as_a_binary_file() -> None:
    """Gitleaks skips input that starts like an archive and calls it clean."""
    fake = FakeGitleaks()
    Gitleaks(run=fake).redact("PK\x03\x04")
    assert fake.kwargs[0]["input"].startswith(b"\n")


# ---------------------------------------------------------------- GS-3: failing closed


def raises(error: Exception) -> Callable[..., Any]:
    def run(*_: Any, **__: Any) -> Any:
        raise error

    return run


@pytest.mark.parametrize(
    "run",
    [
        pytest.param(raises(FileNotFoundError(2, "no such file")), id="missing"),
        pytest.param(raises(PermissionError(13, "denied")), id="not-executable"),
        pytest.param(
            raises(subprocess.TimeoutExpired("gitleaks", 1, output=SECRET.encode())),
            id="timeout",
        ),
        pytest.param(completed(1, b""), id="gitleaks-error"),
        pytest.param(completed(1, b"[]"), id="error-with-valid-json"),
        pytest.param(completed(-9, b"[]"), id="killed"),
        pytest.param(completed(0, b""), id="no-output"),
        pytest.param(completed(0, SECRET.encode()), id="not-json"),
        pytest.param(completed(0, b"\xff"), id="not-utf8"),
        pytest.param(completed(0, b"{}"), id="not-a-list"),
        pytest.param(completed(42, b"[]"), id="leaks-but-none-listed"),
        pytest.param(completed(42, b'[{"RuleID": "x"}]'), id="finding-without-secret"),
        pytest.param(
            completed(42, json.dumps([finding("")]).encode()), id="empty-secret"
        ),
    ],
)
@pytest.mark.parametrize("method", ["redact", "scan_patch"])
def test_gs3_a_failed_scan_raises_and_never_leaks_the_text(
    run: Callable[..., Any], method: str, caplog: pytest.LogCaptureFixture
) -> None:
    with pytest.raises(SecretScanFailed) as caught:
        getattr(Gitleaks(run=run), method)(f"k = {SECRET}")

    # The chained exceptions count too: TimeoutExpired and JSONDecodeError both carry
    # the output they were raised on.
    assert SECRET not in str(caught.value)
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None
    assert SECRET not in caplog.text


def test_gs3_the_default_scanner_path_is_looked_up_not_assumed(tmp_path: Path) -> None:
    missing = tmp_path / "gitleaks"
    with pytest.raises(SecretScanFailed):
        Gitleaks(gitleaks_path=str(missing)).redact("text")
