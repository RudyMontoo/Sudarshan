r"""DT-7 — CODEOWNERS discovery, parsing, and the last-match-wins owner lookup.

GitHub's own docs (fetched 2026-12-15, with Rudra's approval, from
`docs.github.com/.../about-code-owners`; quoted verbatim in the task log §3 because
the search order is the opposite of the obvious guess):

* File search order is `.github/CODEOWNERS`, then the repository root `CODEOWNERS`,
  then `docs/CODEOWNERS` — "GitHub will search for them in that order and use the
  first one it finds." The other two are never read, even if they exist.
* Patterns follow gitignore conventions with three named exceptions: no `!` negation,
  no `[ ]` character ranges, no `\`-escaping a leading `#`. None of the three get
  special handling below — that omission *is* the "not supported": a leading `!` or a
  `[`/`]` is kept as a literal regex character, so the pattern simply never matches a
  real path instead of inverting or ranging, and a line is a comment purely by
  starting with `#` — a backslash in front of it is not stripped, so `\#foo` stays a
  literal pattern that (again) never matches a real path. Nothing here raises on any
  of the three; they are syntactically accepted and semantically inert.
* "Order is important; the last matching pattern takes the most precedence" — DT-7's
  own "last-match-wins", confirmed rather than assumed.
* Owners are `@username`, `@org/team`, or an email address; this module treats an
  owner as an opaque token and never validates its shape — Delivery (DH-6) is the
  consumer that cares what an owner string means.

A cloned repo is untrusted input the same way `call_sites.py` and `sbom.py` already
treat it: an oversized or unparseable CODEOWNERS file yields no owners, never a
snapshot failure, because a dependency or call-site row already stored is still
correct even when ownership is missing.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

logger = logging.getLogger(__name__)

MAX_FILE_BYTES = (
    2_000_000  # same untrusted-content cap as call_sites.DEFAULT_MAX_FILE_BYTES
)

# `.github/` before the root before `docs/` — GitHub's own precedence, see the module
# docstring. First found wins; the rest are never opened.
CODEOWNERS_LOCATIONS: tuple[str, ...] = (
    ".github/CODEOWNERS",
    "CODEOWNERS",
    "docs/CODEOWNERS",
)


@dataclass(frozen=True)
class OwnerRule:
    """One line of CODEOWNERS, in file order — also one row of `owner`
    (`docs/ARCHITECTURE.md` / spec 02 §Tables) once a `repo_id` is attached."""

    path_glob: str
    owners: tuple[str, ...]


def find_codeowners(root: Path) -> Path | None:
    """The one CODEOWNERS file GitHub would use for `root`, or `None`."""
    for relative in CODEOWNERS_LOCATIONS:
        candidate = root / relative
        if candidate.is_file():
            return candidate
    return None


def _translate(pattern: str) -> str:
    """One CODEOWNERS pattern's body → a regex fragment.

    Character by character rather than split-on-`/`, because `**` has to see its
    neighbouring slashes to mean "zero or more directories" (`a/**/b` must match
    `a/b` too) — a per-segment split loses that context at the segment boundary.
    `[`, `]` and `!` fall into the `else` branch with everything else and are
    `re.escape`d like any other literal character — see the module docstring.
    """
    out: list[str] = []
    i = 0
    n = len(pattern)
    while i < n:
        if pattern[i] == "*" and i + 1 < n and pattern[i + 1] == "*":
            j = i + 2
            if j < n and pattern[j] == "/":
                out.append("(?:.*/)?")
                i = j + 1
                continue
            out.append(".*")
            i = j
            continue
        if pattern[i] == "*":
            out.append("[^/]*")
            i += 1
            continue
        out.append(re.escape(pattern[i]))
        i += 1
    return "".join(out)


@lru_cache(maxsize=256)
def _pattern_to_regex(pattern: str) -> re.Pattern[str]:
    """A CODEOWNERS pattern → a compiled regex matching repo-relative, `/`-separated
    paths with no leading slash (the same shape `call_site.file` and
    `dependency.manifest_path` already store).

    Leading `/` anchors to the root; otherwise the pattern may start at any depth.
    Trailing `/` means "this directory and everything under it". Cached because
    `owners_for` re-evaluates every rule for every lookup and a CODEOWNERS file does
    not change between the calls one snapshot makes.
    """
    anchored = pattern.startswith("/")
    body = pattern[1:] if anchored else pattern
    is_dir = body.endswith("/")
    if is_dir:
        body = body[:-1]

    translated = _translate(body)
    prefix = "^" if anchored else "^(?:.*/)?"
    # `owners_for` only ever matches against *file* paths, never a bare directory
    # entry, so a directory pattern needs something *inside* it to match — "docs"
    # alone is a file literally named "docs", not the directory `docs/` meant.
    suffix = "/.*$" if is_dir else "$"
    return re.compile(prefix + translated + suffix)


def parse_codeowners(text: str) -> list[OwnerRule]:
    """Every rule in a CODEOWNERS file, one per distinct `path_glob`, ordered by the
    position of each glob's *last* occurrence.

    A line with a path and no owner is a real (if unusual) CODEOWNERS line — GitHub
    treats it as "no one owns this", which here means "no rule", not a parse error.
    Never raises: the loop below only ever strips and splits on whitespace.

    A repeated `path_glob` collapses to its last occurrence rather than appearing
    twice: `owner`'s primary key is `(repo_id, path_glob)`, so two rows sharing one
    glob could never both be stored, and collapsing is also the semantically correct
    answer — two identical patterns match exactly the same files, so whichever
    occurrence is later always wins "last match" over the earlier one regardless of
    what sits between them.
    """
    owners_by_glob: dict[str, tuple[str, ...]] = {}
    last_seen_at: dict[str, int] = {}
    for position, raw_line in enumerate(text.splitlines()):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        tokens: list[str] = []
        for token in line.split():
            if token.startswith("#"):  # an inline comment after the owners
                break
            tokens.append(token)
        if not tokens:
            continue
        path_glob, *owners = tokens
        if not owners:
            continue
        owners_by_glob[path_glob] = tuple(owners)
        last_seen_at[path_glob] = position

    return [
        OwnerRule(path_glob=path_glob, owners=owners_by_glob[path_glob])
        for path_glob in sorted(last_seen_at, key=lambda glob: last_seen_at[glob])
    ]


def owners_for(rules: list[OwnerRule], file: str) -> list[str]:
    """DT-7: the owners of `file`, last-matching-rule-wins.

    `file` is expected repo-relative and `/`-separated, no leading slash — the same
    convention `call_site.file` already uses.
    """
    best: OwnerRule | None = None
    for rule in rules:
        if _pattern_to_regex(rule.path_glob).match(file):
            best = rule
    return list(best.owners) if best is not None else []


def discover_owner_rules(
    root: Path, *, max_file_bytes: int = MAX_FILE_BYTES
) -> list[OwnerRule]:
    """DT-7, over one checkout. Never raises — see the module docstring."""
    path = find_codeowners(root)
    if path is None:
        return []

    try:
        size = path.stat().st_size
    except OSError:
        return []
    if size > max_file_bytes:
        logger.info(
            "skipping %s: %d bytes is over the %d-byte CODEOWNERS cap",
            path,
            size,
            max_file_bytes,
        )
        return []

    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []

    try:
        return parse_codeowners(text)
    except Exception:
        logger.exception("failed to parse CODEOWNERS at %s; skipping", path)
        return []
