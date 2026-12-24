"""CR-5 and GS-3 against the real Gitleaks binary.

The unit tests fake the JSON; these prove the flags, exit codes and output they assume.
Several cases here are bypasses that a code review found in the first version.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
from sudarshan_shield.secret_scan import (
    MAX_BYTES,
    REDACTED,
    Gitleaks,
    SecretScanFailed,
)

pytestmark = pytest.mark.integration

KIND = "RSA PRIVATE " + "KEY"


def token(label: object) -> str:
    """A GitHub-token-shaped value, assembled so no scanner matches this source file."""
    return "gh" + "p_" + hashlib.sha256(str(label).encode()).hexdigest()[:36]


def encoded(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


KEY_BODY = [
    base64.b64encode(hashlib.sha512(str(n).encode()).digest()).decode()[:64]
    for n in range(12)
]
KEY = "\n".join([f"-----BEGIN {KIND}-----", *KEY_BODY, f"-----END {KIND}-----"])


@pytest.fixture
def scanner() -> Gitleaks:
    path = shutil.which("gitleaks")
    if path is None:
        pytest.skip("gitleaks is not installed (P2-6 task log §9)")
    return Gitleaks(gitleaks_path=path)


def test_cr5_real_gitleaks_redacts_a_token(scanner: Gitleaks) -> None:
    text = f"import os\nTOKEN = '{token('a')}'\nprint(TOKEN)\n"
    assert (
        scanner.redact(text).text == f"import os\nTOKEN = '{REDACTED}'\nprint(TOKEN)\n"
    )


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
@pytest.mark.parametrize("wrap", [None, 60, 64, 76])
def test_cr5_a_private_key_withholds_the_snippet(
    scanner: Gitleaks, newline: str, wrap: int | None
) -> None:
    """Plain, or base64-encoded and wrapped at any width; and any half of either."""
    lines = KEY.split("\n")
    if wrap:
        blob = encoded(KEY)
        lines = [blob[i : i + wrap] for i in range(0, len(blob), wrap)]
    for part in (lines, lines[:-3], lines[3:]):
        text = newline.join(["first", *part, "last"])
        result = scanner.redact(text)
        assert result.withheld == "private-key"
        assert result.text.split("\n") == [REDACTED] * (len(part) + 2)


def test_cr5_an_encoded_token_withholds_the_snippet(scanner: Gitleaks) -> None:
    blob = encoded(f"token = '{token('b')}'")
    result = scanner.redact(f"one\nx = '{blob}'\nthree")
    assert result.withheld == "encoded-secret"
    assert blob not in result.text


@pytest.mark.parametrize(
    ("offset", "magic"),
    [
        (0, "PK\x03\x04"),
        (0, "%PDF"),
        (0, "\x1f\x8b"),
        (0, "\x00\ud800"),
        (128, "DICM"),
        (257, "ustar"),
        (32769, "CD001"),
        (34817, "CD001"),
        (36865, "CD001"),
    ],
)
def test_cr5_text_cannot_pass_itself_off_as_a_binary_file(
    scanner: Gitleaks, offset: int, magic: str
) -> None:
    """Review finding 1. One byte either side too, in case the lead shifts it back."""
    for shift in (-2, -1, 0, 1):
        filler = ("x" * 63 + "\n") * (offset // 64 + 1)
        text = filler[: max(offset + shift, 0)] + magic + f"\nk = '{token('c')}'\n"
        assert token("c") not in scanner.redact(text).text


def test_cr5_secrets_only_file_specific_rules_know_are_found(scanner: Gitleaks) -> None:
    """Review finding 2: these rules look at the file name, which text does not have."""
    password = encoded(hashlib.sha256(b"db").hexdigest())
    manifest = f"kind: Secret\nmetadata:\n  name: db\ndata:\n  database: {password}\n"
    plain = hashlib.sha256(b"nuget").hexdigest()[:20]
    nuget = f'<add key="ClearTextPassword" value="{plain}" />\n'

    assert password not in scanner.redact(manifest).text
    assert plain not in scanner.redact(nuget).text
    added = "".join(f"+{line}\n" for line in manifest.splitlines())
    assert scanner.scan_patch(added) == ["kubernetes-secret-yaml"]


def test_gs3_a_secret_in_the_document_above_does_not_reject_a_patch(
    scanner: Gitleaks,
) -> None:
    """Gitleaks stops at a `---` line, which a diff turns into ` ---`."""
    patch = (
        "@@ -1,8 +1,8 @@\n kind: Secret\n metadata:\n   name: db\n ---\n"
        " kind: ConfigMap\n data:\n"
        "-  LOG_FORMAT: plaintextformat\n+  LOG_FORMAT: structuredjson\n"
    )
    assert scanner.scan_patch(patch, path="s.yaml") == []


def test_gs3_a_kubernetes_secret_without_values_does_not_reject_a_patch(
    scanner: Gitleaks,
) -> None:
    template = "+kind: Secret\n+data:\n+  p: {{ .Values.p | b64enc }}\n"
    rename = "@@ -1,3 +1,3 @@\n kind: Secret\n metadata:\n-  name: a\n+  name: b\n"
    config = "@@ -40,2 +40,2 @@\n data:\n-  LOG_LEVEL: info\n+  LOG_LEVEL: warn\n"
    for patch in (template, rename, rename + config):
        assert scanner.scan_patch(patch, path="s.yaml") == []


def test_cr5_everyday_passwords_in_code_do_not_reject_a_patch(
    scanner: Gitleaks,
) -> None:
    word = "post" + "gres"  # joined here so no scanner reads this file as a password
    patch = f' password = "{word}"\n-requests==2.30.0\n+requests==2.31.0\n'
    assert scanner.scan_patch(patch, path="tests/conftest.py") == []
    assert scanner.scan_patch(patch, path="main.tf") == ["hashicorp-tf-password"]


@pytest.mark.parametrize(
    "line",
    [
        "api_key = '{}' # --mount=type=secret,",
        "import {{ a }} from 'b'; const api_key = '{}'",
    ],
)
def test_gs3_text_on_the_same_line_cannot_hide_a_secret(
    scanner: Gitleaks, line: str
) -> None:
    """Gitleaks' generic rule ignores any line that holds one of these phrases."""
    secret = hashlib.sha256(b"same-line").hexdigest()[:32]
    text = line.format(secret) + "\n"
    assert scanner.scan_patch("+" + text) == ["generic-api-key"]
    assert scanner.redact(text).text == line.format(REDACTED) + "\n"


def test_cr5_no_position_in_the_largest_text_hides_a_secret(scanner: Gitleaks) -> None:
    """Review finding 5: Gitleaks reads in pieces, and used to miss a token on a seam.

    Redaction rescans, which would repair a miss here but not for a lone secret. So the
    first scan has to find them all: one scan to find, one to confirm, never a third.
    """
    for shift in range(0, 48, 5):
        scans: list[int] = []

        def run(*args: Any, **kwargs: Any) -> Any:
            scans.append(1)  # noqa: B023 - used only within this iteration
            return subprocess.run(*args, **kwargs)

        text = "y" * shift + "\n"
        planted: list[str] = []
        while len(text) < MAX_BYTES - 60:
            planted.append(token((shift, len(planted))))
            text += f"k = '{planted[-1]}'\n"
        redacted = Gitleaks(gitleaks_path=scanner.path, run=run).redact(text).text

        assert not [secret for secret in planted if secret in redacted]
        assert len(scans) == 2


@pytest.mark.parametrize("ending", ["api_key = ", "password: ", "token='", "secret\n="])
def test_cr5_text_ending_in_a_secret_name_does_not_break_the_scan(
    scanner: Gitleaks, ending: str
) -> None:
    """The canary that follows the text must not be taken for that name's value."""
    assert scanner.redact(f"x = 1\n{ending}").text == f"x = 1\n{ending}"


def test_gs3_an_allow_comment_or_repo_config_cannot_hide_a_secret(
    scanner: Gitleaks, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / ".gitleaks.toml").write_text('[allowlist]\nregexes = [".*"]\n')
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GITLEAKS_CONFIG", str(tmp_path / ".gitleaks.toml"))
    patch = f"+k = '{token('e')}'  # gitleaks:allow\n"

    assert scanner.scan_patch(patch) == ["github-pat"]


def test_gs3_a_temp_directory_on_gitleaks_skip_list_changes_nothing(
    scanner: Gitleaks, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Gitleaks skips `node_modules` and similar paths without saying so."""
    skipped = tmp_path / "node_modules"
    skipped.mkdir()
    monkeypatch.setattr("sudarshan_shield.secret_scan._SCRATCH", str(skipped))
    # Refusing is as safe as finding it.
    with contextlib.suppress(SecretScanFailed):
        assert token("f") not in scanner.redact(f"k = '{token('f')}'\n").text


def test_gs3_real_gitleaks_passes_a_clean_patch(scanner: Gitleaks) -> None:
    patch = "@@ -1,2 +1,2 @@\n flask==3.1.0\n-requests==2.30.0\n+requests==2.31.0\n"
    assert scanner.scan_patch(patch) == []
