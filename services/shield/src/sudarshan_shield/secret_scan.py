"""CR-5 and GS-3 — Gitleaks over all text bound for the LLM and every patch it returns.

A secret in context is redacted; a secret in a patch is reported so the gate can refuse
it. Either way a scan that did not finish raises: "no findings" and "no scan" must never
look the same, because the caller sends the text to an outside API next.

**Some snippets are withheld whole.** Private keys, Kubernetes Secrets and encoded
values have no reliable edges: a snippet can cut a key in half, and a manifest has many
layouts. Picking the secret parts out went wrong in review again and again, so one sign
of any of them replaces every line.

**Gitleaks skips input without saying so**: content that looks like a binary file, paths
on its allowlist, seams between the pieces of a large input. So every file it is given
starts and ends with a canary, a throwaway token it must report. A missing canary means
the text between them was not fully read, whatever the reason, and the scan fails.

**The text has no say in how it is scanned.** Gitleaks honours allow comments,
`GITLEAKS_CONFIG*` variables and config files in its working directory; hence the flag,
the filtered environment and the private directory. The source file's real name is not
used either: a lock file or anything under `node_modules` would be skipped. A few rules
do need a name, so the text is scanned once under each kind of name they look for.

Errors carry no scanned text, and are raised outside the `except` blocks so the original
exception, which can hold Gitleaks' output, is not chained to them.
"""

from __future__ import annotations

import base64
import json
import os
import re
import secrets
import subprocess
import tempfile
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final, Literal

REDACTED: Final = "[REDACTED]"

# With the lead below, this keeps every file inside the first piece Gitleaks reads
# (100,000 bytes on v8.30.1). Larger text is refused rather than scanned in windows: a
# prompt is at most 6k tokens (CR-2) and a patch 200 lines (GS-4), so it should be cut
# down before it gets here.
MAX_BYTES: Final = 50_000

# Room for `[REDACTED]` being longer than what it replaced, still in that first piece.
_MAX_GROWN_BYTES: Final = MAX_BYTES + 9_000

# Binary formats are recognised by bytes at a fixed place, the deepest being ISO 9660 at
# 36,865. Blank lines up to there keep the text clear of all of them. The canary alone
# would make such text fail; this lets it be scanned.
_LEAD: Final = b"\n" * 40_000

# One name per path-specific rule in Gitleaks v8.30.1's default config.
_FILE_NAMES: Final = ("text.txt", "text.yaml", "text.tf", "text.php", "nuget.config")

# Gitleaks exits 1 for its own errors *and*, by default, for leaks. Asking for another
# code on leaks tells the two apart, and the canaries make it the only good exit code.
_LEAKS_FOUND: Final = 42

# Removing one secret can uncover another, so redaction repeats until a scan comes back
# clean. This only bounds text that never does.
_MAX_PASSES: Final = 10

# Texts in one run: about 18 MB of files, inside the 64 MB that a container's `/dev/shm`
# has by default, and a few seconds, inside the timeout.
TEXTS_IN_A_RUN: Final = 40

# Memory-backed where the system has it, so a killed process leaves nothing on disk.
_SCRATCH: Final = "/dev/shm" if os.access("/dev/shm", os.W_OK) else None

# Gitleaks itself limits it to `.yaml` and `.yml`. It is broad, so a patch to any other
# kind of file is not rejected for it.
_MANIFEST_RULE: Final = "kubernetes-secret-yaml"

# Accepts any `password = "word"`. Fair in Terraform, but in other files it would reject
# ordinary patches, and Gitleaks itself would not apply it there.
_TERRAFORM_RULE: Final = "hashicorp-tf-password"
_TERRAFORM_FILES: Final = (".tf", ".hcl", ".tfvars")

# Gitleaks' generic rule ignores a line that holds one of these. Changing one character,
# in the scanned copy only, means such a phrase cannot shelter a secret beside it.
_LINE_EXCUSES: Final = (
    (re.compile(r"--mount=type=secret,"), "--mount=type=secret;"),
    (re.compile(r"import(?=[ \t]+\{)"), "Import"),
)

# Linear on any input: no pattern here has two repeats that can trade characters.
_KEY_MARKER: Final = re.compile(r"PRIVATE KEY(?: BLOCK)?-----", re.IGNORECASE)
_BASE64_RUN: Final = re.compile(r"[A-Za-z0-9+/=]{16,}")
_SECRET_MANIFEST: Final = re.compile(
    r"\bkind\W{0,10}:\W{0,10}Secret(?:List)?\b|\bstringData\b"
)
_NOT_ALPHANUMERIC: Final = re.compile(r"\\[nr]|[^A-Za-z0-9]")


def _encoded_markers() -> tuple[str, ...]:
    """`PRIVATE KEY` in base64, at each of the three ways it can line up with the text.

    Only the characters that do not depend on what stands before or after it.
    """
    marker = b"PRIVATE KEY"
    found = []
    for shift in range(3):
        encoded = base64.b64encode(b"\0" * shift + marker + b"\0" * 2).decode()
        first, last = -(-shift * 8 // 6), (shift + len(marker)) * 8 // 6
        found.append(encoded[first:last])
    return tuple(found)


_ENCODED_MARKERS: Final = _encoded_markers()

Withheld = Literal["private-key", "kubernetes-secret", "encoded-secret"]
_WITHHOLDING_RULES: Final[dict[str, Withheld]] = {
    "private-key": "private-key",
    _MANIFEST_RULE: "kubernetes-secret",
}

RunCommand = Callable[..., "subprocess.CompletedProcess[bytes]"]


class SecretScanFailed(Exception):
    """The text was not proven free of secrets, so it must not be used."""


class TextNotScanned(SecretScanFailed):
    """The scanner works, but it could not deal with this text."""


class ScanTooSlow(SecretScanFailed):
    """The caller's time was up before the text was scanned."""


@dataclass(frozen=True)
class Redaction:
    """Text that is safe to send, and why it was withheld if it was.

    A withheld snippet has every line replaced. It says nothing about the code, so a
    caller must not read it as evidence that something is absent.
    """

    text: str
    withheld: Withheld | None = None


@dataclass(frozen=True)
class _Finding:
    rule: str
    secret: str = field(repr=False)
    file: str = ""


def _parse(stdout: bytes) -> list[_Finding] | None:
    """Gitleaks' JSON report, or None when it is not one."""
    try:
        report = json.loads(stdout)
        if not isinstance(report, list):
            return None
        findings = [
            _Finding(
                rule=str(item["RuleID"]),
                secret=str(item["Secret"]),
                file=Path(item["File"]).as_posix(),
            )
            for item in report
        ]
    except (ValueError, KeyError, TypeError):
        return None
    # A finding with no value cannot be redacted, and must not be mistaken for none.
    return findings if all(finding.secret for finding in findings) else None


def _has_encoded_key(text: str) -> bool:
    """A base64 private key marker, however the text is wrapped, quoted or prefixed."""
    joined = _NOT_ALPHANUMERIC.sub("", text)
    return any(marker in joined for marker in _ENCODED_MARKERS)


def _has_key_material(text: str) -> bool:
    """A key marker with the start or end of a key beside it, however it is wrapped.

    Code may mention a marker, so that alone is not a key. Commit ids, paths and long
    names are told apart by not mixing capitals, small letters and digits.
    """
    for marker in _KEY_MARKER.finditer(text):
        near = text[max(0, marker.start() - 600) : marker.end() + 600]
        runs = _BASE64_RUN.findall(near.replace("\\n", "\n").replace("\\r", "\n"))
        mixed = [
            run
            for run in runs
            if re.search("[A-Z]", run)
            and re.search("[a-z]", run)
            and re.search("[0-9]", run)
        ]
        if sum(map(len, mixed)) >= 40:
            return True
    return False


def _reason_to_withhold(text: str) -> Withheld | None:
    if _KEY_MARKER.search(text) or _has_encoded_key(text):
        return "private-key"
    return "kubernetes-secret" if _SECRET_MANIFEST.search(text) else None


def _remove(text: str, found: set[str]) -> tuple[str, int]:
    """`text` without the secrets, and how many places were redacted.

    GS-5 checks the `file:line` a model cites, so a redacted block keeps its newlines.
    """
    spans = []
    for secret in found:
        at = text.find(secret)
        while at >= 0:
            spans.append((at, at + len(secret)))
            at = text.find(secret, at + 1)

    # Overlapping secrets are removed as one, or the end of the second would be left.
    merged: list[tuple[int, int]] = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((start, end))

    parts, done = [], 0
    for start, end in merged:
        parts += [text[done:start], REDACTED, "\n" * text.count("\n", start, end)]
        done = end
    return "".join([*parts, text[done:]]), len(merged)


def _is_ignored(finding: _Finding, path: str) -> bool:
    """Whether a finding in the file at `path` does not count.

    An unknown path keeps the Terraform rule: leaving it out must hide nothing.
    """
    # Some rules take any value, so also the marker a redaction left there.
    if not finding.secret.replace(REDACTED, "").strip():
        return True
    terraform = not path or path.lower().endswith(_TERRAFORM_FILES)
    return finding.rule == _TERRAFORM_RULE and not terraform


def _new_canary() -> str:
    return "gh" + "p_" + secrets.token_hex(18)


def _without_excuses(text: str) -> str:
    for excuse, changed in _LINE_EXCUSES:
        text = excuse.sub(changed, text)
    return text


def _check_size(text: str) -> None:
    if len(text.encode("utf-8", errors="replace")) > MAX_BYTES:
        raise SecretScanFailed(f"text is over {MAX_BYTES} bytes")


class Gitleaks:
    """The secret scanner. `counts` holds secrets found, by where: context or patch."""

    def __init__(
        self,
        *,
        gitleaks_path: str = "gitleaks",
        run: RunCommand = subprocess.run,
        timeout_seconds: float = 30.0,
    ) -> None:
        self.path = gitleaks_path
        self._run = run
        self._timeout = timeout_seconds
        self.counts: Counter[str] = Counter()

    def redact(self, text: str, *, path: str = "") -> Redaction:
        """CR-5: `text` with its secrets replaced, or withheld, or an error.

        `path` is where the text came from; it only decides whether Terraform's rule
        applies. Pass as much of the file as fits, and cut the snippet afterwards: the
        middle of a key, with no marker in view, is not recognisable.
        """
        _check_size(text)
        return self._redact_in_pieces(text, path, lambda whole: [whole])

    def _redact_in_pieces(
        self,
        text: str,
        path: str,
        cut: Callable[[str], list[str] | None],
        *,
        in_time: Callable[[], bool] = lambda: True,
        found: set[str] | None = None,
    ) -> Redaction:
        """`redact` for text of any size. `cut` gives pieces that are small enough.

        `found` collects the values that are secrets wherever they stand. What the
        Terraform rule finds can be an everyday word, so that is not one of them.
        """
        original = text
        reason = _reason_to_withhold(text)
        for _ in range(_MAX_PASSES):
            if reason:
                self.counts["context"] += 1
                lines = original.count("\n") + 1
                return Redaction("\n".join([REDACTED] * lines), reason)
            pieces = cut(text)
            if pieces is None:
                raise TextNotScanned("text could not be cut into pieces")
            findings: set[_Finding] = set()
            for at in range(0, len(pieces), TEXTS_IN_A_RUN):
                if not in_time():
                    raise ScanTooSlow("no time left to scan the text")
                findings |= self._scan(pieces[at : at + TEXTS_IN_A_RUN], path)
            if found is not None:
                found |= {f.secret for f in findings if f.rule != _TERRAFORM_RULE}
            if not findings:
                return Redaction(text)
            for finding in findings:
                reason = reason or _WITHHOLDING_RULES.get(finding.rule)
                # Gitleaks also looks inside base64 and similar, and reports the decoded
                # value, which leaves nothing in the text to replace.
                if finding.secret not in text:
                    reason = reason or "encoded-secret"
            if not reason:
                text, places = _remove(text, {finding.secret for finding in findings})
                self.counts["context"] += places
        raise TextNotScanned(f"still not clean after {_MAX_PASSES} passes")

    def scan_patch(self, patch: str, *, path: str = "") -> list[str]:
        """GS-3: the rule ids that fired. Anything but `[]` means reject the patch.

        Give each file's patch its own call, with the `path` it changes. For Kubernetes
        Secrets this knows only what Gitleaks reports, which can miss a value (P2-9).
        """
        _check_size(patch)
        # The patch as sent, and the file it would produce: a multi-line secret is
        # broken up by the diff markers and by the removed lines in between.
        kept = [line for line in patch.split("\n") if not line.startswith("-")]
        result = "\n".join(line[1:] for line in kept)

        yaml = not path or path.lower().endswith((".yaml", ".yml"))
        rules: Counter[str] = Counter()
        for text in (patch, result):
            found = Counter(finding.rule for finding in self._scan([text], path))
            # Diff markers hide the `---` between two YAML documents, and a Secret then
            # seems to own the values of the next one. So only the result counts here.
            if not yaml or text is patch:
                del found[_MANIFEST_RULE]
            if _has_key_material(text) or _has_encoded_key(text):
                found["private-key"] = max(found["private-key"], 1)
            rules |= found
        self.counts["patch"] += rules.total()
        return sorted(rules)

    def _scan(self, texts: list[str], path: str) -> set[_Finding]:
        """What Gitleaks finds in `texts`, all from the file at `path`, once each."""
        files: dict[str, bytes] = {}
        canaries: set[str] = set()
        expected: set[tuple[str, str]] = set()
        for number, text in enumerate(texts):
            data = _without_excuses(text).encode("utf-8", errors="replace")
            if len(data) > _MAX_GROWN_BYTES:
                raise TextNotScanned("text grew too long while it was redacted")
            marks = [_new_canary(), _new_canary()]
            canaries.update(marks)
            first, last = (mark.encode() for mark in marks)
            content = b"%s%s\n\n%s\n\n%s\n" % (_LEAD, first, data, last)
            for name in _FILE_NAMES:
                file = f"{number}/{name}" if number else name
                files[file] = content
                expected.update((file, mark) for mark in marks)
        findings = self._run_gitleaks(files)

        if not expected <= {(finding.file, finding.secret) for finding in findings}:
            raise TextNotScanned("gitleaks did not read all of the text")

        return {
            _Finding(finding.rule, finding.secret)
            for finding in findings
            if finding.secret not in canaries and not _is_ignored(finding, path)
        }

    def _run_gitleaks(self, files: dict[str, bytes]) -> list[_Finding]:
        """Everything Gitleaks reports for `files`, by names that we chose."""
        command = [
            self.path,
            "dir",
            ".",
            "--no-banner",
            "--ignore-gitleaks-allow",
            "--max-decode-depth",
            "5",
            "--log-level",
            "error",
            "--exit-code",
            str(_LEAKS_FOUND),
            "--report-format",
            "json",
            "--report-path",
            "-",
        ]
        env = {k: v for k, v in os.environ.items() if not k.startswith("GITLEAKS")}

        problem = ""
        completed = None
        try:
            # Readable by this user only, and removed afterwards.
            with tempfile.TemporaryDirectory(dir=_SCRATCH) as directory:
                for name, content in files.items():
                    file = Path(directory, name)
                    file.parent.mkdir(exist_ok=True)
                    file.write_bytes(content)
                completed = self._run(
                    command,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    timeout=self._timeout,
                    cwd=directory,
                    env=env,
                )
        except subprocess.TimeoutExpired:
            problem = f"gitleaks timed out after {self._timeout:.0f}s"
        except OSError as error:
            # Including a failed clean-up: the text would still be lying there.
            problem = f"gitleaks could not be run ({type(error).__name__})"
        if completed is None or problem:
            raise SecretScanFailed(problem)

        if completed.returncode != _LEAKS_FOUND:
            raise SecretScanFailed(f"gitleaks failed (exit {completed.returncode})")
        findings = _parse(completed.stdout)
        if findings is None:
            raise SecretScanFailed("gitleaks returned a report that could not be read")
        return findings
