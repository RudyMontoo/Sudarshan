"""CR-5 and GS-3 — Gitleaks over all text bound for the LLM and every patch it returns.

A secret in context is redacted; a secret in a patch is reported so the gate can refuse
it. Either way a scan that did not finish raises: "no findings" and "no scan" must never
look the same, because the caller sends the text to an outside API next.

The text being scanned is not trusted to configure the scan. Gitleaks honours
`gitleaks:allow` comments, `GITLEAKS_CONFIG*` variables and a `.gitleaks.toml` or
`.gitleaksignore` in the working directory; one permissive config there silences every
rule (checked on v8.30.1, see the P2-6 task log). Hence the flag, the filtered
environment and the empty working directory.

Errors carry no scanned text, and are raised outside the `except` blocks so the original
exception, which can hold Gitleaks' output, is not chained to them.
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Final

REDACTED: Final = "[REDACTED]"

# Gitleaks exits 1 for its own errors *and*, by default, for leaks. Asking for another
# code on leaks is what tells the two apart.
_LEAKS_FOUND: Final = 42

# Gitleaks skips input that *starts* like an archive or a PDF (`PK\x03\x04`, `%PDF`) and
# reports it clean, so a file could hide its secrets behind four bytes. Starting every
# scan with a newline defeats that; `_parse` takes the extra line back off.
_LEAD: Final = b"\n"

# Removing one secret can uncover another that overlapped it, so redaction repeats until
# a scan comes back clean. Text that is still not clean after this many is refused.
_MAX_PASSES: Final = 3

RunCommand = Callable[..., "subprocess.CompletedProcess[bytes]"]


class SecretScanFailed(Exception):
    """The text was not proven free of secrets, so it must not be used."""


@dataclass(frozen=True)
class _Finding:
    rule: str
    secret: str = field(repr=False)
    start_line: int
    end_line: int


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
                start_line=int(item["StartLine"]) - len(_LEAD),
                end_line=int(item["EndLine"]) - len(_LEAD),
            )
            for item in report
        ]
    except (ValueError, KeyError, TypeError):
        return None
    return findings if all(finding.secret for finding in findings) else None


def _remove(text: str, findings: list[_Finding]) -> str:
    """`text` without the secrets, and with every line still on its own number.

    GS-5 checks the `file:line` a model cites, so a redacted block keeps its newlines.
    """
    lines = text.split("\n")
    for finding in findings:
        # Gitleaks also looks inside base64 and similar, and then reports the decoded
        # value. That is not in the text to replace, so the lines holding it go instead.
        if finding.secret not in text:
            for index in range(finding.start_line - 1, finding.end_line):
                if 0 <= index < len(lines):
                    lines[index] = REDACTED
    text = "\n".join(lines)

    # Longest first: a secret inside a longer one would otherwise leave the rest behind.
    for secret in sorted({f.secret for f in findings}, key=len, reverse=True):
        text = text.replace(secret, "\n".join([REDACTED] * (secret.count("\n") + 1)))
    return text


class Gitleaks:
    """The secret scanner. `counts` holds secrets found, by where: context or patch."""

    def __init__(
        self,
        *,
        gitleaks_path: str = "gitleaks",
        run: RunCommand = subprocess.run,
        timeout_seconds: float = 30.0,
    ) -> None:
        self._gitleaks = gitleaks_path
        self._run = run
        self._timeout = timeout_seconds
        self.counts: Counter[str] = Counter()

    def redact(self, text: str) -> str:
        """CR-5: `text` with every secret replaced, or an error. Never the raw text."""
        for _ in range(_MAX_PASSES):
            findings = self._scan(text)
            if not findings:
                return text
            self.counts["context"] += len(findings)
            text = _remove(text, findings)
        if self._scan(text):
            raise SecretScanFailed(f"secrets remain after {_MAX_PASSES} passes")
        return text

    def scan_patch(self, patch: str) -> list[str]:
        """GS-3: the rule ids that fired. Anything but `[]` means reject the patch."""
        findings = self._scan(patch)
        self.counts["patch"] += len(findings)
        return sorted({finding.rule for finding in findings})

    def _scan(self, text: str) -> list[_Finding]:
        command = [
            self._gitleaks,
            "stdin",
            "--no-banner",
            "--ignore-gitleaks-allow",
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
        with tempfile.TemporaryDirectory() as empty:
            try:
                completed = self._run(
                    command,
                    input=_LEAD + text.encode("utf-8", errors="replace"),
                    capture_output=True,
                    timeout=self._timeout,
                    cwd=empty,
                    env=env,
                )
            except subprocess.TimeoutExpired:
                problem = f"gitleaks timed out after {self._timeout:.0f}s"
            except OSError as error:
                problem = f"gitleaks could not be run ({type(error).__name__})"
        if completed is None:
            raise SecretScanFailed(problem)

        if completed.returncode not in (0, _LEAKS_FOUND):
            raise SecretScanFailed(f"gitleaks failed (exit {completed.returncode})")
        findings = _parse(completed.stdout)
        if findings is None:
            raise SecretScanFailed("gitleaks returned a report that could not be read")
        if bool(findings) != (completed.returncode == _LEAKS_FOUND):
            raise SecretScanFailed("gitleaks' exit code and report disagree")
        return findings
