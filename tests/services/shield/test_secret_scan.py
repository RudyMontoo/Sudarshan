"""CR-5 and GS-3 — secrets are redacted from context and refused in patches.

Gitleaks is an external program, so it is faked here with the JSON shape v8.30.1 really
emits. `test_integration.py` runs the real binary.

Two things matter as much as finding a secret: a scan that failed or silently skipped
the text must never look like a clean one, and no error may carry the text it scanned.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import subprocess
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from sudarshan_shield.secret_scan import (
    MAX_BYTES,
    REDACTED,
    Gitleaks,
    SecretScanFailed,
)

from tests._support import fake_secret

SECRET = fake_secret("shield-one")
OTHER = fake_secret("shield-two")
# An everyday word, joined at run time so no scanner reads this file as a password.
WORD = "post" + "gres"
CANARY = re.compile("gh" + "p_[0-9a-f]{36}")

BEGIN = "-----BEGIN RSA PRIVATE " + "KEY-----"
END = "-----END RSA PRIVATE " + "KEY-----"
# Real key lines are base64, 64 characters wide.
BODY = [
    base64.b64encode(hashlib.sha384(fake_secret(f"key-{n}").encode()).digest()).decode()
    for n in range(4)
]


class FakeGitleaks:
    """Stands in for `subprocess.run`: reports each known secret found in the files.

    `decoded` maps a string in the text to the secret Gitleaks reports for it, which
    is what happens with base64: the reported value is not in the text.
    """

    def __init__(
        self,
        secrets: dict[str, str] | None = None,
        *,
        decoded: dict[str, str] | None = None,
        skip: Callable[[str, str], bool] = lambda name, token: False,
    ) -> None:
        self.secrets = secrets or {}
        self.decoded = decoded or {}
        self.skip = skip
        self.commands: list[list[str]] = []
        self.envs: list[dict[str, str]] = []
        self.files: list[dict[str, str]] = []
        self.directories: list[Path] = []

    def __call__(
        self, command: list[str], **kwargs: Any
    ) -> subprocess.CompletedProcess[bytes]:
        root = Path(kwargs["cwd"])
        files = {path.name: path.read_bytes().decode() for path in root.iterdir()}
        self.commands.append(command)
        self.envs.append(kwargs["env"])
        self.files.append(files)
        self.directories.append(root)

        report = []
        for name, text in files.items():
            shown = [(token, token, "canary") for token in CANARY.findall(text)]
            shown = [item for item in shown if not self.skip(name, item[0])]
            shown += [(s, s, rule) for s, rule in self.secrets.items() if s in text]
            shown += [
                (at, s, "decoded") for at, s in self.decoded.items() if at in text
            ]
            for at, secret, rule in shown:
                line = text[: text.index(at)].count("\n") + 1
                report.append(
                    {
                        "RuleID": rule,
                        "Secret": secret,
                        "StartLine": line,
                        "EndLine": line + at.count("\n"),
                        "File": name,
                    }
                )
        code = int(command[command.index("--exit-code") + 1]) if report else 0
        return subprocess.CompletedProcess(
            command, code, json.dumps(report).encode(), b""
        )


def completed(code: int, stdout: bytes) -> Callable[..., Any]:
    def run(command: list[str], **_: Any) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(command, code, stdout, SECRET.encode())

    return run


# ------------------------------------------------------------------- CR-5: redaction


def test_cr5_text_without_secrets_is_returned_unchanged() -> None:
    scanner = Gitleaks(run=FakeGitleaks())
    assert scanner.redact("x = 1\r\ny = 2\n").text == "x = 1\r\ny = 2\n"
    assert scanner.counts["context"] == 0


def test_cr5_every_copy_of_every_secret_is_redacted_and_counted() -> None:
    scanner = Gitleaks(run=FakeGitleaks({SECRET: "a", OTHER: "b"}))
    text = f"a = {SECRET}\nb = {OTHER}\nc = {SECRET}\n"

    assert (
        scanner.redact(text).text == f"a = {REDACTED}\nb = {REDACTED}\nc = {REDACTED}\n"
    )
    assert scanner.counts["context"] == 3


def test_cr5_overlapping_secrets_leave_nothing_behind() -> None:
    first, second = "head" + SECRET, SECRET + "tail"
    scanner = Gitleaks(run=FakeGitleaks({first: "a", second: "b", SECRET: "c"}))
    assert scanner.redact(f"k = head{SECRET}tail;").text == f"k = {REDACTED};"


def test_cr5_a_multi_line_secret_keeps_the_line_numbers() -> None:
    """GS-5 checks every cited `file:line`, so redaction must not move later lines."""
    block = f"start\n{SECRET}\n{OTHER}\nstop"
    scanner = Gitleaks(run=FakeGitleaks({block: "a"}))

    lines = scanner.redact(f"first\n{block}\nlast").text.split("\n")

    assert lines == ["first", REDACTED, "", "", "", "last"]


def test_cr5_text_that_never_comes_back_clean_is_refused() -> None:
    scanner = Gitleaks(run=FakeGitleaks({"RED": "a"}))
    with pytest.raises(SecretScanFailed):
        scanner.redact("RED")


def test_cr5_the_marker_itself_is_not_a_secret() -> None:
    """Some rules accept any value, so they flag what a redaction left behind."""
    fake = FakeGitleaks({SECRET: "a", REDACTED: "a"})
    assert Gitleaks(run=fake).redact(f"k = {SECRET}").text == f"k = {REDACTED}"


# ------------------------------------------- CR-5: snippets withheld as a whole


KEY_CUTS = {
    "whole": [BEGIN, *BODY, END],
    "no end": [BEGIN, *BODY],
    "no beginning": [*BODY, END],
    "pgp": [BEGIN.replace("KEY-----", "KEY BLOCK-----"), "Version: 2", "", *BODY],
    "pgp tail": [*BODY, "=aB3d", END.replace("KEY-----", "KEY BLOCK-----")],
}


def withheld(text: str) -> str:
    return "\n".join([REDACTED] * len(text.split("\n")))


@pytest.mark.parametrize("cut", KEY_CUTS.values(), ids=KEY_CUTS.keys())
@pytest.mark.parametrize("line", ["{}", '    "{}\\n"', "# {}", "{}\r"])
def test_cr5_any_part_of_a_private_key_withholds_the_snippet(
    cut: list[str], line: str
) -> None:
    text = "\n".join(["ok()", *(line.format(part) for part in cut), "ok()"])
    scanner = Gitleaks(run=FakeGitleaks())
    result = scanner.redact(text)
    assert result.withheld == "private-key"
    assert result.text == withheld(text)
    assert scanner.counts["context"] == 1


@pytest.mark.parametrize("width", [20, 60, 64, 76, 10_000])
@pytest.mark.parametrize("before", ["", "x", "xy"])
def test_cr5_an_encoded_private_key_withholds_the_snippet(
    width: int, before: str
) -> None:
    """Gitleaks decodes line by line, so where the text wraps used to matter."""
    blob = base64.b64encode((before + "\n".join([BEGIN, *BODY])).encode()).decode()
    text = "\n".join(blob[i : i + width] for i in range(0, len(blob), width))
    for shown in (text, "\n".join(f'  "{row}\\n" +' for row in text.split("\n"))):
        assert Gitleaks(run=FakeGitleaks()).redact(shown).withheld == "private-key"


@pytest.mark.parametrize(
    "text",
    [
        "kind: Secret\ndata:\n  a: b25l\n# note\n  b: dHdv\n",
        "data:\n  a: b25l\nkind: 'Secret'\n",
        '{"apiVersion":"v1","kind":"Secret","data":{"a":"b25l"}}',
        'last-applied: "{\\"kind\\":\\"Secret\\",\\"data\\":{}}"',
        "kind: SecretList\nitems: []\n",
        f"stringData:\n  password: {WORD}\n",
        "+kind:   Secret\n",
    ],
)
def test_cr5_what_looks_like_a_kubernetes_secret_is_withheld(text: str) -> None:
    result = Gitleaks(run=FakeGitleaks()).redact(text)
    assert result.withheld == "kubernetes-secret"
    assert result.text == withheld(text)


@pytest.mark.parametrize(
    "text",
    [
        "kind: ConfigMap\ndata:\n  mode: fast\n",
        "kind: SecretProviderClass\n",
        "kind: 'secret' | 'public'\n",
        'TypeMeta{Kind: "Secret"}\n',
        "# rotate the private key, then the secret\nkind = secret_kind(x)\n",
    ],
)
def test_cr5_ordinary_text_is_not_withheld(text: str) -> None:
    result = Gitleaks(run=FakeGitleaks()).redact(text)
    assert result.withheld is None
    assert result.text == text


def test_cr5_a_secret_only_visible_after_decoding_withholds_the_snippet() -> None:
    scanner = Gitleaks(run=FakeGitleaks(decoded={"ZW5jb2RlZA": SECRET}))
    result = scanner.redact("one\nblob = ZW5jb2RlZA;\nthree")
    assert result.withheld == "encoded-secret"
    assert result.text == withheld("1\n2\n3")


@pytest.mark.parametrize("rule", ["private-key", "kubernetes-secret-yaml"])
def test_cr5_what_gitleaks_calls_a_key_or_manifest_is_withheld(rule: str) -> None:
    result = Gitleaks(run=FakeGitleaks({SECRET: rule})).redact(f"a\n{SECRET}\nb")
    assert result.withheld is not None
    assert result.text == withheld("1\n2\n3")


@pytest.mark.parametrize(
    "text",
    [
        BEGIN + "\n" + " " * 49_000 + "!",
        "kind: Secret\n" + "data:\n" * 8_000,
        "kind" + " " * 49_000,
        "kind " * 9_000,
        "import" + " " * 49_000,
        "PRIVATE " * 6_000,
        "\n" * 49_000,
    ],
)
def test_gs3_no_text_can_stall_the_scan(text: str) -> None:
    """The timeout covers Gitleaks only, so our own checks have to be linear."""
    scanner = Gitleaks(run=FakeGitleaks())
    start = time.perf_counter()
    scanner.redact(text)
    scanner.scan_patch(text)
    assert time.perf_counter() - start < 2


def test_gs3_a_patch_that_only_mentions_a_key_marker_is_not_a_hit() -> None:
    patch = f'+if line == "{BEGIN}":\n+    start(line)\n'
    assert Gitleaks(run=FakeGitleaks()).scan_patch(patch) == []


@pytest.mark.parametrize(
    "beside",
    [
        "# see commit " + "0123456789abcdef" * 2 + "01234567",
        "# docs/guides/security/authentication/certificates/rotation",
    ],
)
def test_gs3_a_key_marker_near_a_long_word_is_not_a_hit(beside: str) -> None:
    patch = f'+{beside}\n+if "{BEGIN}" in text:\n+{beside}\n'
    assert Gitleaks(run=FakeGitleaks()).scan_patch(patch) == []


@pytest.mark.parametrize("sign", ["+", '+    "', "+# "])
@pytest.mark.parametrize("width", [20, 32, 64])
def test_gs3_a_cut_key_is_reported_however_it_is_wrapped(sign: str, width: int) -> None:
    blob = "".join(BODY)
    rows = [blob[i : i + width] for i in range(0, len(blob), width)]
    for part in ([BEGIN, *rows], [*rows, END]):
        patch = "\n".join(sign + row for row in part)
        assert Gitleaks(run=FakeGitleaks()).scan_patch(patch) == ["private-key"]


def test_gs3_the_manifest_rule_counts_only_in_yaml_files() -> None:
    """Gitleaks limits it to those; a fixture in a test file is not a manifest."""
    rule = "kubernetes-secret-yaml"
    scanner = Gitleaks(run=FakeGitleaks({SECRET: rule}))
    patch = f"+  a: {SECRET}\n"
    assert scanner.scan_patch(patch, path="tests/test_x.py") == []
    for path in ("s.yaml", "S.YML", ""):
        assert scanner.scan_patch(patch, path=path) == [rule]


def test_gs3_a_patch_with_part_of_a_key_is_reported() -> None:
    patch = "\n".join(["+" + line for line in [BEGIN, *BODY]])
    assert Gitleaks(run=FakeGitleaks()).scan_patch(patch) == ["private-key"]


# --------------------------------------------------------------------- GS-3: patches


def test_gs3_a_patch_with_secrets_reports_the_rules_that_fired() -> None:
    scanner = Gitleaks(run=FakeGitleaks({SECRET: "b", OTHER: "a"}))
    assert scanner.scan_patch(f"+k = {SECRET}\n+j = {OTHER}\n") == ["a", "b"]
    assert scanner.counts["patch"] == 2


def test_gs3_a_clean_patch_reports_nothing() -> None:
    scanner = Gitleaks(run=FakeGitleaks())
    assert scanner.scan_patch("-requests==2.30.0\n+requests==2.31.0\n") == []
    assert scanner.counts["patch"] == 0


def test_gs3_a_secret_split_by_diff_markers_is_still_found() -> None:
    """The `+` on each line, and a removed line between, are not in the new file."""
    fake = FakeGitleaks({f"{SECRET}\n{OTHER}": "a"})
    assert Gitleaks(run=fake).scan_patch(f"+{SECRET}\n-old\n+{OTHER}\n") == ["a"]


# -------------------------------- GS-3: what is scanned has no say in how it is scanned


def test_gs3_the_scanned_repo_cannot_configure_the_scanner(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GITLEAKS_CONFIG", "/tmp/evil.toml")
    monkeypatch.setenv("GITLEAKS_CONFIG_TOML", "[allowlist]")
    fake = FakeGitleaks()

    Gitleaks(run=fake).redact("text")

    assert "--ignore-gitleaks-allow" in fake.commands[0]
    assert not [name for name in fake.envs[0] if name.startswith("GITLEAKS")]
    assert not [name for name in fake.files[0] if name.startswith(".")]


def test_gs3_the_weak_terraform_rule_only_counts_in_terraform_files() -> None:
    """It accepts any quoted word as a password, which would reject ordinary code."""
    scanner = Gitleaks(run=FakeGitleaks({WORD: "hashicorp-tf-password"}))
    text = f'password = "{WORD}"\n'
    assert scanner.redact(text, path="tests/conftest.py").text == text
    assert scanner.scan_patch(text, path="a.py") == []
    # Not knowing the file is no reason to look away.
    assert scanner.scan_patch(text) == ["hashicorp-tf-password"]
    assert scanner.redact(text, path="infra/DB.TF").text == f'password = "{REDACTED}"\n'
    assert scanner.scan_patch(text, path="db.hcl") == ["hashicorp-tf-password"]


def test_gs3_the_source_path_is_never_used_as_a_file_name() -> None:
    fake = FakeGitleaks()
    Gitleaks(run=fake).redact("text", path="../../node_modules/yarn.lock")
    assert not [name for name in fake.files[0] if "yarn" in name or "/" in name]


def test_gs3_the_command_does_not_depend_on_version_defaults() -> None:
    fake = FakeGitleaks()
    Gitleaks(run=fake).redact("text")
    assert "--max-decode-depth" in fake.commands[0]


def test_gs3_the_text_is_never_on_the_command_line_or_left_on_disk() -> None:
    fake = FakeGitleaks({SECRET: "a"})
    Gitleaks(run=fake).redact(SECRET)
    assert all(SECRET not in part for command in fake.commands for part in command)
    assert not any(directory.exists() for directory in fake.directories)


def test_gs3_the_files_are_removed_when_the_scan_fails() -> None:
    seen: list[Path] = []

    def run(command: list[str], **kwargs: Any) -> Any:
        seen.append(Path(kwargs["cwd"]))
        raise subprocess.TimeoutExpired(command, 1)

    with pytest.raises(SecretScanFailed):
        Gitleaks(run=run).redact(SECRET)
    assert seen
    assert not seen[0].exists()


# ---------------------------------------------------------------- GS-3: failing closed


def test_gs3_a_file_gitleaks_skipped_is_not_a_clean_file() -> None:
    names = FakeGitleaks()
    Gitleaks(run=names).redact("text")
    assert len(names.files[0]) > 1

    for skipped in names.files[0]:

        def skip(name: str, _token: str, skipped: str = skipped) -> bool:
            return name == skipped

        with pytest.raises(SecretScanFailed):
            Gitleaks(run=FakeGitleaks(skip=skip)).redact("text")


@pytest.mark.parametrize("position", [0, 1])
def test_gs3_a_file_gitleaks_read_only_in_part_is_not_a_clean_file(
    position: int,
) -> None:
    seen: list[str] = []

    def skip(_name: str, token: str) -> bool:
        if token not in seen:
            seen.append(token)
        return seen.index(token) == position

    with pytest.raises(SecretScanFailed):
        Gitleaks(run=FakeGitleaks(skip=skip)).redact("text")


def test_gs3_text_over_the_tested_size_is_refused() -> None:
    scanner = Gitleaks(run=FakeGitleaks())
    assert scanner.redact("x" * MAX_BYTES).text
    for method in (scanner.redact, scanner.scan_patch):
        with pytest.raises(SecretScanFailed):
            method("x" * (MAX_BYTES + 1))
        with pytest.raises(SecretScanFailed):
            method("é" * (MAX_BYTES // 2 + 1))


def test_cr5_redaction_does_not_push_text_over_the_limit() -> None:
    text = f"{SECRET} " * (MAX_BYTES // (len(SECRET) + 1))
    assert SECRET not in Gitleaks(run=FakeGitleaks({SECRET: "a"})).redact(text).text
    short = "x\n" * (MAX_BYTES // 2 - 100)
    fake = FakeGitleaks({short: "a"})
    assert Gitleaks(run=fake).redact(short + "end").text.endswith("\nend")


def test_gs3_a_full_disk_is_a_failed_scan(monkeypatch: pytest.MonkeyPatch) -> None:
    def full(*_: Any) -> int:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(Path, "write_bytes", full)
    with pytest.raises(SecretScanFailed):
        Gitleaks(run=FakeGitleaks()).redact("text")


def test_gs3_files_that_could_not_be_removed_are_reported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Stuck(tempfile.TemporaryDirectory[str]):
        def __exit__(self, *details: Any) -> None:
            super().__exit__(*details)
            raise OSError(16, "Device or resource busy")

    monkeypatch.setattr(tempfile, "TemporaryDirectory", Stuck)
    with pytest.raises(SecretScanFailed):
        Gitleaks(run=FakeGitleaks()).redact("text")


def test_gs3_a_finding_without_a_value_is_not_dropped() -> None:
    fake = FakeGitleaks(decoded={"text": ""})
    with pytest.raises(SecretScanFailed):
        Gitleaks(run=fake).redact("text")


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
        pytest.param(completed(0, b"[]"), id="clean-but-no-canary"),
        pytest.param(completed(42, b""), id="no-output"),
        pytest.param(completed(42, SECRET.encode()), id="not-json"),
        pytest.param(completed(42, b"\xff"), id="not-utf8"),
        pytest.param(completed(42, b"{}"), id="not-a-list"),
        pytest.param(completed(42, b"[]"), id="leaks-but-none-listed"),
        pytest.param(completed(42, b'[{"RuleID": "x"}]'), id="incomplete-finding"),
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


def test_gs3_a_missing_program_is_refused(tmp_path: Path) -> None:
    missing = tmp_path / "gitleaks"
    with pytest.raises(SecretScanFailed):
        Gitleaks(gitleaks_path=str(missing)).redact("text")
