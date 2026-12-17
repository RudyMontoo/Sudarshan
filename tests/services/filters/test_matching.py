"""FI-4 through `match_repo`, ROADMAP P1-9c.

`matching.py`'s narrowing step is the one place that knows about the import-root /
distribution-name mismatch (its own module docstring says so). These tests exercise
that narrowing end to end via `match_repo`, rather than `reachability_of` directly
(which `tests/services/filters/test_reachability.py` already covers on
pre-narrowed input) — the bug this task fixes lives entirely upstream of that
function.
"""

from __future__ import annotations

from uuid import uuid4

from sudarshan_common.models import EventType
from sudarshan_filters.matching import match_repo
from sudarshan_filters.reachability import Reachability

from tests.services.filters._fakes import call_site, dependency, package_subject


def test_fi4_p1_9c_yaml_import_root_proves_reachability_for_a_pyyaml_advisory() -> None:
    """`call_site.package` is the raw import root (`yaml`); the advisory's subject is
    the distribution name (`pyyaml`). Before P1-9c this mismatch meant zero call sites
    were ever handed to `reachability_of`, so the verdict could never be `proven`."""
    match = match_repo(
        repo_id=uuid4(),
        subject=package_subject(name="pyyaml", symbols=["yaml.load"]),
        event_type=EventType.vulnerability,
        dependencies=[dependency(package="pyyaml", version="5.3")],
        call_sites=[call_site("yaml.load", package="yaml")],
    )

    assert match is not None
    assert match.reachability.verdict is Reachability.proven
    assert match.reachability.call_sites == (call_site("yaml.load", package="yaml"),)


def test_fi4_p1_9c_yaml_import_root_yields_not_reachable_when_none_match() -> None:
    """Extraction found call sites for this package (so there is evidence to check
    against), and none of them is the symbol the advisory names."""
    match = match_repo(
        repo_id=uuid4(),
        subject=package_subject(name="pyyaml", symbols=["yaml.load"]),
        event_type=EventType.vulnerability,
        dependencies=[dependency(package="pyyaml", version="5.3")],
        call_sites=[call_site("yaml.safe_load", package="yaml")],
    )

    assert match is not None
    assert match.reachability.verdict is Reachability.not_reachable


def test_fi4_p1_9c_bs4_import_root_proves_reachability_for_bs4_advisory() -> None:
    match = match_repo(
        repo_id=uuid4(),
        subject=package_subject(name="beautifulsoup4", symbols=["BeautifulSoup"]),
        event_type=EventType.vulnerability,
        dependencies=[dependency(package="beautifulsoup4", version="5.3")],
        call_sites=[call_site("bs4.BeautifulSoup", package="bs4")],
    )

    assert match is not None
    assert match.reachability.verdict is Reachability.proven


def test_fi4_an_import_root_outside_the_table_still_yields_unknown() -> None:
    """A package whose import root neither equals its distribution name nor appears
    in the table must still degrade safely to `unknown` — never a guess, and never
    `not_reachable` (Rudra's condition 2)."""
    match = match_repo(
        repo_id=uuid4(),
        subject=package_subject(
            name="some-distribution", symbols=["some_distribution.run"]
        ),
        event_type=EventType.vulnerability,
        dependencies=[dependency(package="some-distribution", version="5.3")],
        call_sites=[
            call_site("totally_unknown_mod.run", package="totally_unknown_mod")
        ],
    )

    assert match is not None
    assert match.reachability.verdict is Reachability.unknown


def test_fi4_p1_9c_table_is_not_consulted_outside_pypi() -> None:
    """The table is PyPI-specific (DT-4 keeps npm names as published); a call site
    whose package happens to be a table key must not be matched for a non-PyPI
    subject."""
    match = match_repo(
        repo_id=uuid4(),
        subject=package_subject(ecosystem="npm", name="pyyaml", symbols=["yaml.load"]),
        event_type=EventType.vulnerability,
        dependencies=[dependency(ecosystem="npm", package="pyyaml", version="5.3")],
        call_sites=[call_site("yaml.load", package="yaml")],
    )

    assert match is not None
    assert match.reachability.verdict is Reachability.unknown
