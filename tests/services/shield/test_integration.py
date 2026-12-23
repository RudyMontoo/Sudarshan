"""CR-5 and GS-3 against the real Gitleaks binary.

The unit tests fake the JSON; these prove the flags, exit codes and output they assume.
"""

from __future__ import annotations

import base64
import hashlib
import shutil
from pathlib import Path

import pytest
from sudarshan_shield.secret_scan import REDACTED, Gitleaks

pytestmark = pytest.mark.integration


def token(label: str) -> str:
    """A GitHub-token-shaped value, assembled so no scanner matches this source file."""
    return "gh" + "p_" + hashlib.sha256(label.encode()).hexdigest()[:36]


def private_key() -> str:
    lines = [
        base64.b64encode(hashlib.sha512(str(n).encode()).digest()).decode()[:64]
        for n in range(6)
    ]
    kind = "RSA PRIVATE " + "KEY"
    return "\n".join([f"-----BEGIN {kind}-----", *lines, f"-----END {kind}-----"])


@pytest.fixture
def scanner() -> Gitleaks:
    path = shutil.which("gitleaks")
    if path is None:
        pytest.skip("gitleaks is not installed (P2-6 task log §9)")
    return Gitleaks(gitleaks_path=path)


def test_cr5_real_gitleaks_redacts_a_token(scanner: Gitleaks) -> None:
    text = f"import os\nTOKEN = '{token('a')}'\nprint(TOKEN)\n"
    assert scanner.redact(text) == f"import os\nTOKEN = '{REDACTED}'\nprint(TOKEN)\n"


def test_cr5_real_gitleaks_keeps_line_numbers_around_a_key(scanner: Gitleaks) -> None:
    key = private_key()
    redacted = scanner.redact(f"first\n{key}\nlast\n")

    assert redacted.split("\n")[1 + len(key.split("\n"))] == "last"
    assert not any(line in redacted for line in key.split("\n")[1:-1])


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_cr5_real_gitleaks_handles_both_line_endings(
    scanner: Gitleaks, newline: str
) -> None:
    secret, key = token("b"), private_key().replace("\n", newline)
    redacted = scanner.redact(f"a = '{secret}'{newline}{key}{newline}last")

    assert secret not in redacted
    assert key.split(newline)[1] not in redacted
    assert redacted.split("\n")[-1] == "last"


def test_cr5_real_gitleaks_redacts_a_base64_encoded_token(scanner: Gitleaks) -> None:
    encoded = base64.b64encode(f"token = '{token('c')}'".encode()).decode()
    redacted = scanner.redact(f"one\nblob = '{encoded}'\nthree")

    assert encoded not in redacted
    assert redacted.startswith("one\n")
    assert redacted.endswith("\nthree")


def test_cr5_real_gitleaks_scans_text_holding_odd_characters(scanner: Gitleaks) -> None:
    secret = token("d")
    for odd in ("\x00", "\ud800", "é\u200b", "PK\x03\x04", "\x1f\x8b"):
        assert secret not in scanner.redact(f"{odd}\nk = '{secret}'\n"), repr(odd)


def test_gs3_an_allow_comment_or_repo_config_cannot_hide_a_secret(
    scanner: Gitleaks, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / ".gitleaks.toml").write_text('[allowlist]\nregexes = [".*"]\n')
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GITLEAKS_CONFIG", str(tmp_path / ".gitleaks.toml"))
    patch = f"+k = '{token('e')}'  # gitleaks:allow\n"

    assert scanner.scan_patch(patch) == ["github-pat"]


def test_gs3_real_gitleaks_passes_a_clean_patch(scanner: Gitleaks) -> None:
    assert scanner.scan_patch("-requests==2.30.0\n+requests==2.31.0\n") == []
