"""DT-5 — call sites via tree-sitter: the walk, the untrusted-input caps, and dispatch.

A cloned repo is untrusted input the same way `clone.py` already treats it: this module
only ever **parses** file content (via `call_sites_python.py` / `call_sites_javascript
.py`) and never executes anything found in it. Two caps keep a crafted or merely huge
repo from turning one snapshot into an unbounded job:

* a per-file byte cap — a file over it is skipped and counted, never even read;
* an overall wall-clock budget for the whole scan — hitting it stops the walk and
  returns whatever was already found, rather than failing the snapshot. A dependency row
  from Syft is still correct even when a call-site row is missing, so losing call sites
  must never turn an otherwise-good snapshot into a failed one.

Directories the walk never descends into: `.git` (never source), and the same vendor
segments `sbom.py` already treats as vendored (`vendor`, `third_party`, `thirdparty`,
`vendored`) plus `node_modules` — a call site inside a dependency's own source is that
dependency calling itself, not the repo using the dependency.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path

from sudarshan_twin import call_sites_javascript, call_sites_python

logger = logging.getLogger(__name__)

DEFAULT_MAX_FILE_BYTES = 2_000_000
DEFAULT_TIMEOUT_SECONDS = 120.0

SKIP_DIRECTORIES = frozenset(
    {".git", "vendor", "third_party", "thirdparty", "vendored", "node_modules"}
)

Extractor = Callable[[bytes], list[tuple[str, str, int]]]

# suffix -> extractor. Python first, then JS and TypeScript, per DT-5's own ordering.
_SUFFIX_EXTRACTORS: dict[str, Extractor] = {
    ".py": call_sites_python.extract,
    ".js": call_sites_javascript.extract,
    ".jsx": call_sites_javascript.extract,
    ".mjs": call_sites_javascript.extract,
    ".cjs": call_sites_javascript.extract,
    ".ts": call_sites_javascript.extract_typescript,
    ".mts": call_sites_javascript.extract_typescript,
    ".cts": call_sites_javascript.extract_typescript,
    ".tsx": call_sites_javascript.extract_tsx,
}


@dataclass(frozen=True)
class CallSiteRow:
    """One row of `call_site` (`docs/ARCHITECTURE.md`), before a `repo_id` is
    attached."""

    package: str
    symbol: str
    file: str
    line: int


def _is_under_a_skipped_directory(relative: Path) -> bool:
    return any(part in SKIP_DIRECTORIES for part in relative.parts[:-1])


def _iter_source_files(root: Path) -> Iterator[tuple[Path, Extractor]]:
    """Every file under `root` tree-sitter has an extractor for, in a stable order —
    `sorted()` is what makes a repeat scan of an unchanged tree produce the same rows in
    the same order, which is what DT-8's idempotency means for a table with no primary
    key to de-duplicate on."""
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        extractor = _SUFFIX_EXTRACTORS.get(path.suffix)
        if extractor is None:
            continue
        if _is_under_a_skipped_directory(path.relative_to(root)):
            continue
        yield path, extractor


def extract_call_sites(
    root: Path,
    *,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    now: Callable[[], float] = time.monotonic,
) -> list[CallSiteRow]:
    """DT-5: every call site under `root`. Never raises — a file this cannot afford to
    parse (too large) or cannot usefully parse is skipped, not a snapshot failure; see
    the module docstring."""
    deadline = now() + timeout_seconds
    rows: list[CallSiteRow] = []

    for path, extractor in _iter_source_files(root):
        if now() >= deadline:
            logger.warning(
                "call-site scan stopped at its %.0fs budget; returning %d row(s) "
                "found so far",
                timeout_seconds,
                len(rows),
            )
            return rows

        try:
            size = path.stat().st_size
        except OSError:
            continue
        if size > max_file_bytes:
            logger.info(
                "skipping %s: %d bytes is over the %d-byte call-site cap",
                path,
                size,
                max_file_bytes,
            )
            continue

        try:
            source = path.read_bytes()
        except OSError:
            continue

        relative = path.relative_to(root).as_posix()
        try:
            found = extractor(source)
        except Exception:
            # Untrusted content tree-sitter's own grammar could not make sense of —
            # skipped, not fatal. Never swallowed silently: logged with a traceback.
            logger.exception("call-site extraction failed for %s; skipping", path)
            continue

        rows.extend(
            CallSiteRow(package=package, symbol=symbol, file=relative, line=line)
            for package, symbol, line in found
        )

    return rows
