"""ROADMAP P1-9c — a small, verified table of PyPI import-root -> distribution-name
mismatches.

DT-5's tree-sitter extractor stores the raw Python import root in `call_site.package`
(`import yaml` -> `"yaml"`). DT-4 stores the PEP 503-normalised distribution name in
`dependency.package` / `PackageSubject.name` (`"pyyaml"`). For most packages the two
are the same string; for a few well-known ones they are not, and `matching.py`'s
narrowing (a plain `==`) can never match those without help.

We have no installed-package metadata (`top_level.txt`/`RECORD`) for repos we only
scan — Syft reads manifests and lockfiles, not a site-packages tree, so nothing in a
snapshot ever carries this mapping as evidence. Each entry below was instead verified
by downloading the distribution's own published wheel from pypi.org /
files.pythonhosted.org this session (read-only, no installs; the exact evidence is
recorded next to the entry and in `logs/work/2026-12-16_P1-9c.md` §3) and is never
expanded from memory.

The table is intentionally small: ROADMAP P1-11 is where real repos' unmatched import
roots get measured, and *that* evidence is what should grow this table next, one line
and one test at a time in `tests/services/filters/test_import_map.py` -- not a larger
guessed-up-front list.
"""

from __future__ import annotations

# import root -> the distribution name(s) verified to ship it as a top-level module.
# Frozenset-valued (not a single string) because an import root can legitimately be
# shipped by more than one distribution; a table entry must never collapse that to a
# single guess, even though both entries below happen to be one-to-one.
IMPORT_ROOT_TO_DISTRIBUTIONS: dict[str, frozenset[str]] = {
    # pyyaml-6.0.5.dist-info/top_level.txt (wheel
    # pyyaml-6.0.5-cp310-cp310-macosx_10_15_x86_64.whl): "_yaml", "yaml".
    "yaml": frozenset({"pyyaml"}),
    # beautifulsoup4-4.15.0-py3-none-any.whl ships no top_level.txt (its build
    # backend does not emit one); every non-dist-info path in the wheel's own file
    # listing sits under the single top-level directory "bs4/".
    "bs4": frozenset({"beautifulsoup4"}),
}


def distributions_for_import_root(import_root: str) -> frozenset[str]:
    """The distribution name(s) known to ship `import_root` as a top-level module.

    An empty `frozenset()` for anything not in the table -- including an empty or
    blank `import_root` -- is the answer "we don't know", never a guess. Callers
    (`matching.py`) must keep treating that as "no extra candidate", not as a reason
    to widen a match.
    """
    return IMPORT_ROOT_TO_DISTRIBUTIONS.get(import_root, frozenset())


__all__ = ["IMPORT_ROOT_TO_DISTRIBUTIONS", "distributions_for_import_root"]
