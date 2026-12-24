"""EO-4 — the advisory text and the code around each call, read when a run starts.

The golden set holds no source code, only file names and line numbers, so a run reads the
code from GitHub at the case's pinned commit. That address can never show other content.
The advisory text can change; each result therefore keeps a hash of its question.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from collections.abc import Callable
from urllib.parse import quote

from sudarshan_ops.evals.cases import CallSite, Case

Fetch = Callable[[str], bytes]
Redact = Callable[[str], str]

LINES_AROUND = 10
MAX_MANIFEST_PLACES = 8  # for each manifest
MAX_CODE_CHARS = 12_000  # about 4k tokens, the top of CR-2's evidence budget
_SCAN_BYTES = 45_000  # the Shield scans at most 50,000 bytes at a time
_LONGEST_LINE_BYTES = 5_000
_MAX_RESPONSE_BYTES = 10_000_000
_GITHUB = re.compile(r"https://github\.com/([\w.-]+/[\w.-]+)")


class SourceGone(Exception):
    """The repo snapshot or the advisory is no longer there (spec 07: mark it stale)."""


def fetch(url: str) -> bytes:
    try:
        with urllib.request.urlopen(url, timeout=30) as response:
            body: bytes = response.read(_MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as error:
        if error.code in (404, 410):
            raise SourceGone(url) from error
        raise
    if len(body) > _MAX_RESPONSE_BYTES:
        raise ValueError(f"{url} is larger than {_MAX_RESPONSE_BYTES} bytes")
    return body


def redact_all(text: str, redact: Redact) -> str:
    """CR-5 for text of any size. The number of lines never changes.

    It is scanned in pieces of whole lines. A key that falls across two pieces is still
    found: the first holds its BEGIN line and the second its END line, and either is
    enough. A line too long to scan is minified code or data, and is left out unread.
    """
    pieces: list[list[str]] = [[]]
    size = 0
    for line in text.split("\n"):
        length = len(line.encode("utf-8", "replace")) + 1
        if length > _LONGEST_LINE_BYTES:
            line, length = "[LINE TOO LONG]", 16
        if size + length > _SCAN_BYTES:
            pieces.append([])
            size = 0
        pieces[-1].append(line)
        size += length
    return "\n".join(redact("\n".join(piece)) for piece in pieces)


def advisory_text(case: Case, fetch: Fetch) -> str:
    source_id = next(s.source_id for s in case.event.sources if s.source == "osv")
    url = f"https://api.osv.dev/v1/vulns/{quote(source_id, safe='')}"
    advisory = json.loads(fetch(url))
    return f"{advisory.get('summary', '')}\n\n{advisory.get('details', '')}".strip()


def _read_lines(case: Case, file: str, fetch: Fetch, redact: Redact) -> list[str]:
    """One file at the pinned commit, redacted whole.

    Cutting comes afterwards: the middle of a key, without its BEGIN line, looks like any
    other text. A key hides its own file (or piece of it), no other.
    """
    match = _GITHUB.fullmatch(case.repo.url)
    if match is None:
        raise ValueError(f"not a GitHub repo: {case.repo.url}")
    base = f"https://raw.githubusercontent.com/{match[1]}/{case.repo.commit}"
    text = fetch(f"{base}/{quote(file)}").decode("utf-8", "replace")
    return redact_all(text, redact).split("\n")


def manifest_lines(case: Case, fetch: Fetch, redact: Redact) -> str:
    """The numbered manifest lines that name the package, with the two lines below them.

    A lock file names a package once for itself and once for every package that needs it.
    Places that show the installed version come first, its own entry before all others.
    """
    files: dict[str, list[str]] = {}
    shown: dict[str, set[int]] = {}
    for row in case.repo.dependencies:
        if row.manifest_path not in files:
            files[row.manifest_path] = _read_lines(
                case, row.manifest_path, fetch, redact
            )
        lines = files[row.manifest_path]
        # PyPI names treat `-`, `_` and `.` alike.
        name = re.sub(r"[-_.]", "[-_.]", re.escape(row.package).replace("\\", ""))
        # `next` is not `@next/env`, `next/link` or `next-auth`.
        named = re.compile(rf"(?<![\w.@-]){name}(?![\w-]|/(?!\d))", re.IGNORECASE)
        # `next@15.0.4:`, `"node_modules/next": {`, `name = "next"`, `/next/15.0.4:`
        own = re.compile(
            rf"""\s*(?:name = )?["']?/?(?:\S*node_modules/)?{name}(?![\w-]|/(?!\d))""",
            re.IGNORECASE,
        )
        places = [
            range(number, min(len(lines), number + 2) + 1)
            for number, line in enumerate(lines, start=1)
            if named.search(line)
        ]
        places.sort(
            key=lambda place: (
                not any(row.version in lines[number - 1] for number in place),
                own.match(lines[place[0] - 1]) is None,
                # Another package's list of needs is always deeper than an entry.
                len(lines[place[0] - 1]) - len(lines[place[0] - 1].lstrip()),
            )
        )
        for place in places[:MAX_MANIFEST_PLACES]:
            shown.setdefault(row.manifest_path, set()).update(place)
    return _render(files, shown)


def _one_of_each_symbol_first(sites: list[CallSite]) -> list[CallSite]:
    """With 600 calls of one package, the first 20 must not all be the same function."""
    seen: set[str] = set()
    first: list[CallSite] = []
    rest: list[CallSite] = []
    for site in sites:
        (rest if site.symbol in seen else first).append(site)
        seen.add(site.symbol)
    return first + rest


def code_around_calls(case: Case, fetch: Fetch, redact: Redact) -> tuple[str, int]:
    """Numbered code around the calls that fit, and how many calls did not fit."""
    files: dict[str, list[str]] = {}
    shown: dict[str, set[int]] = {}
    used = left_out = 0
    for site in _one_of_each_symbol_first(case.repo.call_sites):
        if site.line in shown.get(site.file, set()):
            continue
        if used >= MAX_CODE_CHARS:
            left_out += 1
            continue
        if site.file not in files:
            files[site.file] = _read_lines(case, site.file, fetch, redact)
        lines = files[site.file]
        window = range(
            max(1, site.line - LINES_AROUND),
            min(len(lines), site.line + LINES_AROUND) + 1,
        )
        new = set(window) - shown.get(site.file, set())
        cost = sum(len(lines[number - 1]) + 8 for number in new)
        if used + cost > MAX_CODE_CHARS:
            left_out += 1
            continue
        shown.setdefault(site.file, set()).update(new)
        used += cost
    return _render(files, shown), left_out


def _render(files: dict[str, list[str]], shown: dict[str, set[int]]) -> str:
    out: list[str] = []
    for file, numbers in shown.items():
        out.append(f"--- {file}")
        previous = None
        for number in sorted(numbers):
            if previous is not None and number != previous + 1:
                out.append("...")
            out.append(f"{number}: {files[file][number - 1].rstrip()}")
            previous = number
    return "\n".join(out)
