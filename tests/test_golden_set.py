"""EO-2 — golden cases are complete and consistent, and approved answers stay put."""

from __future__ import annotations

import json
import urllib.request
from collections.abc import Callable
from functools import cache
from pathlib import Path
from typing import Any
from urllib.parse import quote

import pytest
from sudarshan_common.models import VersionRange

from tests._golden import (
    APPROVED,
    GOLDEN,
    RepoSnapshot,
    answer_hash,
    approved,
    awaiting_review,
    case_ids,
    changed_since_approval,
    expected_of,
    fingerprints,
    in_range,
    kev_checks,
    line_hash,
    names_symbol,
    problems_in,
)

COMMIT = "0123456789" * 4
SITE = "app/load.py:3"
KEV_FILE = f"https://github.com/cisagov/kev-data/blob/{COMMIT}/known_exploited_vulnerabilities.json"
CHECKED = f"(checked 2026-01-02, {KEV_FILE})"


def write(case: Path, name: str, data: dict[str, Any]) -> None:
    (case / name).write_text(json.dumps(data), encoding="utf-8")


def edit(case: Path, name: str, **changes: Any) -> None:
    data = json.loads((case / name).read_text("utf-8"))
    write(case, name, data | changes)


@pytest.fixture
def case(tmp_path: Path) -> Path:
    """A made-up case with nothing wrong in it, for the tests below to break."""
    folder = tmp_path / "made-up"
    folder.mkdir()
    write(
        folder,
        "event.json",
        {
            "event_id": "00000000-0000-4000-8000-000000000001",
            "version": 1,
            "event_type": "vulnerability",
            "subject": {
                "kind": "package",
                "ecosystem": "pypi",
                "name": "pyyaml",
                "ranges": [{"introduced": "0", "fixed": "5.4"}],
            },
            "aliases": ["CVE-0000-0000"],
            "severity": "critical",
            "epss": None,
            "exploited": False,
            "trust": 0.9,
            "sources": [],
            "lane": "critical",
            "first_seen_at": "2026-01-01T00:00:00Z",
            "updated_at": "2026-01-01T00:00:00Z",
        },
    )
    write(
        folder,
        "repo.json",
        {
            "url": "https://github.com/example/example",
            "commit": COMMIT,
            "licence": "MIT",
            "dependencies": [
                {
                    "ecosystem": "pypi",
                    "package": "pyyaml",
                    "version": "5.3",
                    "manifest_path": "requirements.txt",
                    "direct": True,
                    "scope": "runtime",
                    "pinned": True,
                    "vendored": False,
                }
            ],
            "call_sites": [
                {
                    "package": "pyyaml",
                    "symbol": "yaml.load",
                    "file": "app/load.py",
                    "line": 3,
                }
            ],
        },
    )
    write(
        folder,
        "expected.json",
        {
            "relevant": True,
            "reachable": "proven",
            "severity": "critical",
            "fix": "Upgrade to 5.4.",
            "must_cite": [SITE],
        },
    )
    (folder / "SOURCES.md").write_text(
        f"Commit {COMMIT}\n\n- KEV: CVE-0000-0000 not listed {CHECKED}\n"
        f"- `{SITE}` sha256 {'a' * 64}\n",
        encoding="utf-8",
    )
    return folder


def test_eo2_a_complete_case_has_no_problems(case: Path) -> None:
    assert problems_in(case) == []


def drop_a_file(case: Path) -> None:
    (case / "SOURCES.md").unlink()


def no_fingerprint(case: Path) -> None:
    (case / "SOURCES.md").write_text(f"Commit {COMMIT}\n", encoding="utf-8")


def another_commit(case: Path) -> None:
    text = (case / "SOURCES.md").read_text("utf-8")
    (case / "SOURCES.md").write_text(text.replace(COMMIT, "main"), encoding="utf-8")


def set_kev(case: Path, *lines: str) -> None:
    text = (case / "SOURCES.md").read_text("utf-8").splitlines()
    kept = [line for line in text if not line.startswith("- KEV:")]
    added = [f"- KEV: {line}" for line in lines]
    (case / "SOURCES.md").write_text("\n".join(kept + added) + "\n", encoding="utf-8")


def drop_exploited(case: Path) -> None:
    event = json.loads((case / "event.json").read_text("utf-8"))
    del event["exploited"]
    write(case, "event.json", event)


def exploited_but_not_checked(case: Path) -> None:
    set_kev(case, "not checked: no CVE")
    edit(case, "event.json", exploited=True)


def edit_first(case: Path, key: str, **changes: Any) -> None:
    repo = json.loads((case / "repo.json").read_text("utf-8"))
    repo[key][0] |= changes
    write(case, "repo.json", repo)


def edit_subject(case: Path, **changes: Any) -> None:
    subject = json.loads((case / "event.json").read_text("utf-8"))["subject"]
    edit(case, "event.json", subject=subject | changes)


def set_ranges(case: Path, *ranges: dict[str, str]) -> None:
    edit_subject(case, ranges=list(ranges))


def harmless_malware(case: Path) -> None:
    edit(case, "event.json", event_type="malicious_package")
    edit(case, "expected.json", reachable="not_reachable", severity=None, fix=None)


SOURCE = {
    "source": "osv",
    "source_id": "GHSA-aaaa-aaaa-aaaa",
    "url": "https://osv.dev/vulnerability/GHSA-aaaa-aaaa-aaaa",
    "trust": 0.9,
    "withdrawn": None,
}
OTHER_EVENT = "00000000-0000-4000-8000-000000000002"
NOT_AFFECTED = {"relevant": False, "reachable": "unknown"}
IRRELEVANT = {"relevant": False, "severity": None, "fix": None}


@pytest.mark.parametrize(
    ("spoil", "says"),
    [
        (drop_a_file, "files are"),
        (no_fingerprint, "no fingerprint"),
        (another_commit, "pinned commit"),
        (lambda c: edit(c, "repo.json", commit="main"), "commit"),
        (lambda c: edit(c, "repo.json", url="https://example.com/a/b"), "url"),
        (lambda c: edit(c, "repo.json", dependencies=[]), "does not list"),
        (lambda c: edit(c, "expected.json", reachable=True), "reachable"),
        (lambda c: edit(c, "expected.json", note="x"), "note"),
        (lambda c: edit(c, "expected.json", must_cite=[]), "must_cite is empty"),
        (lambda c: edit(c, "expected.json", must_cite=[SITE, SITE]), "twice"),
        (lambda c: edit(c, "expected.json", must_cite=["app/load.py"]), "must_cite"),
        (lambda c: edit(c, "expected.json", must_cite=["a/../b.py:1"]), "must_cite"),
        (lambda c: edit(c, "expected.json", must_cite=["../b.py:1"]), "must_cite"),
        (lambda c: edit(c, "expected.json", fix=None), "affected, but fix"),
        (lambda c: edit(c, "expected.json", reachable="unknown"), "not an answer"),
        (lambda c: set_kev(c), "KEV"),
        (drop_exploited, "exploited"),
        (lambda c: edit(c, "event.json", lane="normal"), "lane"),
        (lambda c: edit(c, "event.json", severity="low"), "lane"),
        (lambda c: edit(c, "event.json", exploited=True), "exploited is True"),
        (
            lambda c: set_kev(c, f"CVE-0000-0000 listed 2026-01-01 {CHECKED}"),
            "exploited is False",
        ),
        (lambda c: set_kev(c, "CVE-0000-0000 not listed"), "KEV"),
        (lambda c: set_kev(c, "CVE-0000-0000 not listed (checked today)"), "KEV"),
        (lambda c: set_kev(c, f"CVE-1111-1111 not listed {CHECKED}"), "CVE-0000-0000"),
        (lambda c: edit(c, "event.json", aliases=[]), "names it"),
        (lambda c: set_kev(c, "not checked:"), "KEV"),
        (exploited_but_not_checked, "exploited is True"),
        (
            lambda c: set_kev(
                c,
                f"CVE-0000-0000 listed 2026-01-01 {CHECKED}",
                f"CVE-0000-0000 not listed {CHECKED}",
            ),
            "disagree",
        ),
        (lambda c: set_ranges(c, {"introduced": "0"}), "without an end"),
        (lambda c: edit_subject(c, symbol=["yaml.load"]), "symbol"),
        (
            lambda c: edit(c, "event.json", sources=[SOURCE | {"trusted": 1}]),
            "trusted",
        ),
        (
            lambda c: edit(c, "event.json", withdrawn="2026-01-02T00:00:00Z"),
            "withdrawn",
        ),
        (lambda c: edit(c, "event.json", superseded_by=OTHER_EVENT), "superseded"),
        (lambda c: edit_first(c, "dependencies", pinned=False), "not pinned"),
        (harmless_malware, "malicious package"),
        (lambda c: edit(c, "expected.json", relevant="true"), "relevant"),
        (lambda c: edit_first(c, "call_sites", line="3"), "line"),
        (lambda c: edit(c, "event.json", exploited="false"), "exploited"),
        (lambda c: edit(c, "expected.json", **NOT_AFFECTED), "not affected, but"),
        (lambda c: edit(c, "event.json", severity="scary"), "severity"),
        (lambda c: edit(c, "event.json", severty="low"), "severty"),
        (lambda c: edit_first(c, "dependencies", version="5.4"), "in range"),
        (
            lambda c: edit(c, "expected.json", **IRRELEVANT, reachable="unknown"),
            "in range",
        ),
        (lambda c: edit(c, "expected.json", **IRRELEVANT), "must be unknown"),
        (lambda c: set_ranges(c), "range"),
        (lambda c: set_ranges(c, {"introduced": "0", "fixd": "5.4"}), "range"),
        (lambda c: edit(c, "repo.json", call_sites=[]), "no call site"),
        (lambda c: edit_first(c, "call_sites", file="../../x.py"), "inside the repo"),
        (
            lambda c: edit_first(c, "dependencies", manifest_path="/etc/x"),
            "inside the repo",
        ),
    ],
)
def test_eo2_a_faulty_case_is_reported(
    case: Path, spoil: Callable[[Path], None], says: str
) -> None:
    spoil(case)
    assert says in "\n".join(problems_in(case))


def test_eo2_a_repo_that_lists_another_package_is_reported(case: Path) -> None:
    repo = json.loads((case / "repo.json").read_text("utf-8"))
    repo["call_sites"][0]["package"] = "ruamel.yaml"
    write(case, "repo.json", repo)
    assert "another package" in "\n".join(problems_in(case))


def test_eo2_a_known_exploited_case_says_when_it_was_listed(case: Path) -> None:
    set_kev(case, f"CVE-0000-0000 listed 2026-01-01 {CHECKED}")
    edit(case, "event.json", exploited=True)
    assert problems_in(case) == []


def test_eo2_a_case_can_say_that_kev_was_not_checked(case: Path) -> None:
    """The event schema has only true and false, so SOURCES.md says it."""
    set_kev(case, "not checked: the advisory has no CVE")
    assert problems_in(case) == []


def test_eo2_a_cve_the_advisory_names_through_another_one_counts(case: Path) -> None:
    edit(case, "event.json", aliases=["GHSA-aaaa-aaaa-aaaa"], exploited=True)
    set_kev(
        case,
        f"CVE-0000-0000 listed 2026-01-01 {CHECKED} via GHSA-bbbb-bbbb-bbbb, "
        "which the advisory names",
    )
    assert problems_in(case) == []


def test_eo2_a_flaw_without_a_fix_has_to_say_so(case: Path) -> None:
    set_ranges(case, {"introduced": "0"})
    with (case / "SOURCES.md").open("a", encoding="utf-8") as sources:
        sources.write("\nNo fixed version: every release is affected.\n")
    assert problems_in(case) == []


def test_eo2_malware_needs_no_call_site(case: Path) -> None:
    """Installing it is enough, so there may be no call to show."""
    edit(case, "event.json", event_type="malicious_package")
    edit(case, "repo.json", call_sites=[])
    assert problems_in(case) == []


@pytest.mark.parametrize(
    ("ecosystem", "installed", "fixed", "inside"),
    [
        ("pypi", "5.10", "5.9", False),
        ("pypi", "5.9", "5.10", True),
        ("npm", "10.1.0", "10.1.3", True),
        ("npm", "10.1.3", "10.1.3", False),
        ("npm", "1.0.0-beta.1", "1.0.0", True),
    ],
)
def test_eo2_versions_are_compared_as_versions(
    ecosystem: str, installed: str, fixed: str, inside: bool
) -> None:
    ranges = [VersionRange(introduced="0", fixed=fixed)]
    assert in_range(ecosystem, installed, ranges) is inside


@pytest.mark.parametrize(
    ("ecosystem", "installed"), [("npm", "0.0.0-canary.1"), ("pypi", "0.dev1")]
)
@pytest.mark.parametrize("introduced", ["0", None])
def test_eo2_introduced_zero_means_every_early_version(
    ecosystem: str, installed: str, introduced: str | None
) -> None:
    assert in_range(ecosystem, installed, [VersionRange(introduced=introduced)])


def test_eo2_a_local_build_of_the_last_affected_version_is_inside() -> None:
    ranges = [VersionRange(introduced="1.0", last_affected="2.0")]
    assert in_range("pypi", "2.0+cu118", ranges)


@pytest.mark.parametrize(
    ("symbol", "line", "named"),
    [
        ("yaml.load", "x = yaml.load(text)", True),
        ("yaml.load", "x = yaml.safe_load(text)", False),
        ("sharp", "const s = sharp(file);", True),
        ("sharp", "const s = $sharp(file);", False),
    ],
)
def test_eo2_a_call_site_names_the_whole_function(
    symbol: str, line: str, named: bool
) -> None:
    assert names_symbol(line, symbol) is named


def test_eo2_a_last_affected_version_is_inside() -> None:
    ranges = [VersionRange(introduced="1.0", last_affected="2.0")]
    assert in_range("pypi", "2.0", ranges)
    assert not in_range("pypi", "2.1", ranges)
    assert not in_range("pypi", "0.9", ranges)


@pytest.mark.parametrize(
    "name", ["event.json", "repo.json", "expected.json", "SOURCES.md"]
)
def test_eo2_changing_an_approved_case_is_noticed(case: Path, name: str) -> None:
    locked = {case.name: answer_hash(case)}
    assert changed_since_approval(case.parent, locked) == []
    (case / name).write_bytes((case / name).read_bytes() + b"\n")
    assert changed_since_approval(case.parent, locked) == [case.name]


def test_eo2_an_approved_case_that_lost_a_file_is_noticed(case: Path) -> None:
    locked = {case.name: answer_hash(case)}
    (case / "expected.json").unlink()
    assert changed_since_approval(case.parent, locked) == [case.name]


def test_eo2_a_case_nobody_approved_is_waiting_for_review(case: Path) -> None:
    assert awaiting_review(case.parent, {}) == [case.name]
    assert awaiting_review(case.parent, {case.name: answer_hash(case)}) == []


def test_eo2_a_deleted_approved_case_is_noticed(tmp_path: Path) -> None:
    assert changed_since_approval(tmp_path, {"gone": "0" * 64}) == ["gone"]


# ------------------------------------------------------------------ the real cases


def test_eo2_the_golden_set_is_not_empty() -> None:
    """The tests below pass on nothing at all, so this one says there is something."""
    assert case_ids()


@pytest.mark.parametrize("name", case_ids())
def test_eo2_every_golden_case_is_complete(name: str) -> None:
    assert problems_in(GOLDEN / name) == []


@pytest.mark.parametrize("names", [case_ids(), sorted(approved(APPROVED))])
def test_eo2_at_least_half_the_cases_are_not_affected(names: list[str]) -> None:
    """Of all cases, and of the approved ones, which are the only ones that count."""
    affected = [expected_of(GOLDEN / name).affected for name in names]
    assert affected.count(False) >= affected.count(True)


def test_eo2_approved_answers_have_not_changed() -> None:
    assert changed_since_approval(GOLDEN, approved(APPROVED)) == []


@pytest.mark.integration
@pytest.mark.parametrize("name", case_ids())
def test_eo2_cited_lines_are_what_the_repo_holds(name: str) -> None:
    """Reads the public files at the pinned commit. Text only; nothing is run."""
    repo = RepoSnapshot.model_validate_json((GOLDEN / name / "repo.json").read_bytes())
    raw = "https://raw.githubusercontent.com/" + repo.url.removeprefix(
        "https://github.com/"
    )

    @cache
    def text(path: str) -> str:
        with urllib.request.urlopen(
            f"{raw}/{repo.commit}/{quote(path)}", timeout=10
        ) as reply:
            content: bytes = reply.read()
        return content.decode("utf-8")

    for cite, digest in fingerprints(GOLDEN / name).items():
        path, line = cite.rsplit(":", 1)
        assert line_hash(text(path), int(line)) == digest, cite
    for site in repo.call_sites:
        assert names_symbol(text(site.file).split("\n")[site.line - 1], site.symbol), (
            site
        )


@cache
def kev_listed(source: str) -> dict[str, str]:
    raw = source.replace("https://github.com/", "https://raw.githubusercontent.com/", 1)
    with urllib.request.urlopen(raw.replace("/blob/", "/", 1), timeout=30) as reply:
        rows = json.load(reply)["vulnerabilities"]
    return {row["cveID"]: row["dateAdded"] for row in rows}


@pytest.mark.integration
@pytest.mark.parametrize("name", case_ids())
def test_eo2_kev_answers_are_what_cisa_published(name: str) -> None:
    for check in kev_checks(GOLDEN / name):
        assert kev_listed(check.source).get(check.cve) == check.listed, check
