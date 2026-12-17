"""ROADMAP P1-9c — the checked-in import-root -> distribution-name table.

Every entry here was verified this session against the package's own published wheel
on pypi.org / files.pythonhosted.org (read-only, no installs; see
`logs/work/2026-12-16_P1-9c.md` §3), not guessed from memory. An import root outside
the table must stay unmapped — never a guess, per Rudra's condition for this task.
"""

from __future__ import annotations

from sudarshan_filters.import_map import distributions_for_import_root


def test_p1_9c_yaml_import_root_maps_to_the_pyyaml_distribution() -> None:
    """`pyyaml-6.0.5.dist-info/top_level.txt` reads `_yaml`, `yaml`."""
    assert distributions_for_import_root("yaml") == frozenset({"pyyaml"})


def test_p1_9c_bs4_import_root_maps_to_the_beautifulsoup4_distribution() -> None:
    """`beautifulsoup4-4.15.0`'s wheel ships no `top_level.txt`; every non-dist-info
    path in the archive sits under the single top-level directory `bs4/`."""
    assert distributions_for_import_root("bs4") == frozenset({"beautifulsoup4"})


def test_p1_9c_an_import_root_outside_the_table_stays_unmapped() -> None:
    """Unknown means unknown, never a guess."""
    assert distributions_for_import_root("totally_unknown_mod") == frozenset()


def test_p1_9c_an_empty_import_root_stays_unmapped() -> None:
    assert distributions_for_import_root("") == frozenset()
