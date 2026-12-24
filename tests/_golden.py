"""EO-2 — reads and checks the golden set in `evals/golden/`.

`problems_in(case)` returns every fault it finds as text, so one run shows all of them.
Nothing here decides an answer. A case is checked for being complete and consistent;
whether its answer is *right* is what `SOURCES.md` is for and what Rudra reviews.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Annotated, Any, Literal

import packaging.version
import semver
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, ValidationError
from sudarshan_common.models import (
    CanonicalEvent,
    EventType,
    PackageSubject,
    Severity,
    SourceRef,
    VersionRange,
)

from tests._support import REPO_ROOT

GOLDEN = REPO_ROOT / "evals" / "golden"
APPROVED = GOLDEN / "approved.json"
FILES = ("event.json", "repo.json", "expected.json", "SOURCES.md")

Text = Annotated[str, Field(min_length=1)]
Line = Annotated[int, Field(ge=1)]
Commit = Annotated[str, Field(pattern=r"^[0-9a-f]{40}$")]


def _inside_the_repo(value: str) -> str:
    path = PurePosixPath(value)
    if path.is_absolute() or ".." in path.parts:
        raise ValueError("must name a file inside the repo")
    return value


RepoPath = Annotated[Text, AfterValidator(_inside_the_repo)]
Cite = Annotated[
    str,
    Field(pattern=r"^[^\s:`]+:[1-9][0-9]*$"),
    AfterValidator(_inside_the_repo),
]

# "- `src/app.py:12` sha256 <64 hex digits>"
_FINGERPRINT = re.compile(r"^- `([^`]+)` sha256 ([0-9a-f]{64})\b", re.MULTILINE)

_CVE = r"CVE-[0-9]{4}-[0-9]{4,}"
_DAY = r"[0-9]{4}-[0-9]{2}-[0-9]{2}"
# "CVE-2023-4863 listed 2023-09-13 (checked 2026-12-24, <CISA's file at one commit>)",
# "CVE-2020-14343 not listed (checked ...)" or "not checked: <reason>".
_KEV_CHECKED = re.compile(
    rf"(?P<cve>{_CVE}) (?:not listed|listed (?P<listed>{_DAY})) "
    rf"\(checked {_DAY}, (?P<source>https://github\.com/cisagov/kev-data/blob/"
    r"[0-9a-f]{40}/known_exploited_vulnerabilities\.json)\)"
    r"(?P<via> via GHSA(?:-[0-9a-z]{4}){3}, which the advisory names)?"
)
_KEV_NOT_CHECKED = re.compile(r"not checked: \S.*")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Dependency(_Strict):
    ecosystem: Literal["pypi", "npm"]
    package: Text
    version: Text
    manifest_path: RepoPath
    direct: bool
    scope: Literal["runtime", "dev"]
    pinned: bool
    vendored: bool


class CallSite(_Strict):
    package: Text
    symbol: Text
    file: RepoPath
    line: Line


class RepoSnapshot(_Strict):
    url: Annotated[str, Field(pattern=r"^https://github\.com/[\w.-]+/[\w.-]+$")]
    commit: Commit
    licence: Text
    dependencies: list[Dependency]
    call_sites: list[CallSite]


class Expected(_Strict):
    relevant: bool
    reachable: Literal["proven", "not_reachable", "unknown"]
    severity: Severity | None
    fix: Text | None
    must_cite: list[Cite]

    @property
    def affected(self) -> bool:
        return self.relevant and self.reachable != "not_reachable"


def case_ids(root: Path = GOLDEN) -> list[str]:
    if not root.is_dir():
        return []
    return sorted(path.name for path in root.iterdir() if path.is_dir())


def expected_of(case: Path) -> Expected:
    return Expected.model_validate_json((case / "expected.json").read_bytes())


def fingerprints(case: Path) -> dict[str, str]:
    """`file:line` to the SHA-256 of that line, as `SOURCES.md` lists them."""
    return dict(_FINGERPRINT.findall((case / "SOURCES.md").read_text("utf-8")))


@dataclass(frozen=True)
class KevCheck:
    cve: str
    listed: str | None  # the day CISA added it, or None when it is not on the list
    source: str
    via_another_advisory: bool


def _kev_lines(case: Path) -> list[str]:
    text = (case / "SOURCES.md").read_text("utf-8")
    prefix = "- KEV:"
    return [
        line.removeprefix(prefix).strip()
        for line in text.splitlines()
        if line.startswith(prefix)
    ]


def kev_checks(case: Path) -> list[KevCheck]:
    """What `SOURCES.md` says about CISA's list of known exploited flaws."""
    found = map(_KEV_CHECKED.fullmatch, _kev_lines(case))
    return [
        KevCheck(m["cve"], m["listed"], m["source"], m["via"] is not None)
        for m in found
        if m
    ]


def _kev_problems(case: Path, event: CanonicalEvent) -> list[str]:
    """`exploited` can only be true or false, so "not checked" is written down."""
    lines, checks = _kev_lines(case), kev_checks(case)
    skipped = [line for line in lines if _KEV_NOT_CHECKED.fullmatch(line)]
    if not lines:
        return ["SOURCES.md has no KEV line"]
    if len(checks) + len(skipped) != len(lines) or (checks and skipped):
        return ["SOURCES.md has a KEV line that cannot be read, or two that disagree"]

    problems = []
    if len({check.cve for check in checks}) != len(checks):
        problems.append("two KEV lines about one CVE; they may disagree")
    cves = {alias for alias in event.aliases if alias.startswith("CVE-")}
    if checks and (missing := cves - {check.cve for check in checks}):
        problems.append(f"SOURCES.md has no KEV check for {sorted(missing)}")
    for check in checks:
        if check.cve not in cves and not check.via_another_advisory:
            problems.append(
                f"{check.cve} is not in aliases; say which advisory names it"
            )
    listed = any(check.listed for check in checks)
    if event.exploited != listed:
        problems.append(f"exploited is {event.exploited}, on the KEV list is {listed}")
    return problems


def line_hash(content: str, line: int) -> str:
    """The SHA-256 of one line, without its line ending or outer spaces."""
    return hashlib.sha256(content.split("\n")[line - 1].strip().encode()).hexdigest()


def answer_hash(case: Path) -> str:
    """One hash over a whole case, so changing any part of it changes this."""
    digest = hashlib.sha256()
    for name in FILES:
        digest.update(hashlib.sha256((case / name).read_bytes()).digest())
    return digest.hexdigest()


def approved(path: Path = APPROVED) -> dict[str, str]:
    data: dict[str, str] = json.loads(path.read_text("utf-8"))
    return data


def _version(ecosystem: str, text: str) -> Any:
    if ecosystem == "pypi":
        return packaging.version.Version(text)
    return semver.Version.parse(text, optional_minor_and_patch=True)


def in_range(ecosystem: str, installed: str, ranges: list[VersionRange]) -> bool:
    """Is this version in one of the event's ranges?

    Written apart from the Filters code on purpose: the golden set has to be able to
    disagree with it (EO-2).
    """
    version = _version(ecosystem, installed)
    for row in ranges:
        # "0" is OSV's way to say "from the start", so `0.0.0-canary.1` is inside too.
        start = None if row.introduced in (None, "0") else row.introduced
        if start is not None and version < _version(ecosystem, start):
            continue
        if row.fixed is not None and version >= _version(ecosystem, row.fixed):
            continue
        # `2.0+cu118` is a build of 2.0, although it sorts above it.
        public = _version(ecosystem, version.public) if ecosystem == "pypi" else version
        if row.last_affected is not None and public > _version(
            ecosystem, row.last_affected
        ):
            continue
        return True
    return False


def names_symbol(line: str, symbol: str) -> bool:
    """Does the line name this function itself, and not `safe_load` for `load`?"""
    called = re.escape(symbol.rsplit(".", 1)[-1])
    return re.search(rf"(?<![\w$]){called}(?![\w$])", line) is not None


def _event_problems(case: Path, event: CanonicalEvent) -> list[str]:
    """The shared event model ignores names it does not know; a typo must not pass."""
    raw = json.loads((case / "event.json").read_bytes())
    parts: list[tuple[str, type[BaseModel], list[dict[str, Any]]]] = [
        ("event.json", CanonicalEvent, [raw]),
        ("subject", PackageSubject, [raw["subject"]]),
        ("range", VersionRange, raw["subject"].get("ranges", [])),
        ("source", SourceRef, raw["sources"]),
    ]
    problems = [
        f"{where} has unknown fields {sorted(unknown)}"
        for where, model, rows in parts
        for row in rows
        if (unknown := set(row) - set(model.model_fields))
    ]
    assert isinstance(event.subject, PackageSubject)
    ranges = event.subject.ranges
    if not ranges:
        problems.append("event.json has no range")
    no_end = any(not (row.fixed or row.last_affected) for row in ranges)
    if no_end and "No fixed version" not in (case / "SOURCES.md").read_text("utf-8"):
        problems.append(
            'a range without an end; SOURCES.md must say "No fixed version"'
        )
    if event.withdrawn or event.superseded_by:
        problems.append("the event is withdrawn or superseded")
    return problems


def _lane(event: CanonicalEvent) -> str:
    """SM-7, written apart from the Sensor Mesh for the same reason as `in_range`."""
    critical = (
        event.exploited
        or event.event_type is EventType.malicious_package
        or event.severity is Severity.critical
        or (event.epss or 0.0) >= 0.5
    )
    return "critical" if critical else "normal"


def problems_in(case: Path) -> list[str]:
    found = {path.name for path in case.iterdir()}
    if found != set(FILES):
        return [f"files are {sorted(found)}, expected {sorted(FILES)}"]
    try:
        event = CanonicalEvent.model_validate_json(
            (case / "event.json").read_bytes(), strict=True
        )
        repo = RepoSnapshot.model_validate_json((case / "repo.json").read_bytes())
        answer = expected_of(case)
    except ValidationError as error:
        return [f"{error.title}: {error}"]

    subject = event.subject
    if not isinstance(subject, PackageSubject):
        return ["the event is not about a package"]
    problems = _event_problems(case, event)
    problems += _kev_problems(case, event)
    if event.lane != _lane(event):
        problems.append(f"lane is {event.lane}, SM-7 says {_lane(event)}")
    of_package = [
        row
        for row in repo.dependencies
        if (row.ecosystem, row.package) == (subject.ecosystem, subject.name)
    ]
    if len(of_package) != len(repo.dependencies) or any(
        site.package != subject.name for site in repo.call_sites
    ):
        problems.append("repo.json lists another package than the event's")
    if answer.relevant and not of_package:
        problems.append("relevant, but repo.json does not list the package")
    if any(not row.pinned for row in of_package):
        # FI-3 asks about every version the manifest allows; one version cannot answer.
        problems.append("the dependency is not pinned, so one version decides nothing")
    try:
        inside = any(
            in_range(row.ecosystem, row.version, subject.ranges) for row in of_package
        )
    except ValueError as error:
        problems.append(f"a version cannot be read: {error}")
    else:
        if inside != answer.relevant:
            problems.append(f"relevant is {answer.relevant}, in range is {inside}")
    if answer.relevant and answer.reachable == "unknown":
        problems.append("relevant but unknown is not an answer; use another case")
    if (
        answer.relevant
        and event.event_type is EventType.malicious_package
        and answer.reachable != "proven"
    ):
        problems.append("a malicious package in range is proven: installing is enough")
    if not answer.relevant and answer.reachable != "unknown":
        problems.append("not relevant, so reachable must be unknown")
    if (
        answer.reachable == "proven"
        and event.event_type is EventType.vulnerability
        and not repo.call_sites
    ):
        problems.append("proven, but repo.json shows no call site")
    if answer.affected and not (answer.fix and answer.severity):
        problems.append("affected, but fix or severity is missing")
    if not answer.affected and (answer.fix or answer.severity):
        problems.append("not affected, but a fix or severity is given")
    if not answer.must_cite:
        problems.append("must_cite is empty")
    if len(set(answer.must_cite)) != len(answer.must_cite):
        problems.append("must_cite names a line twice")
    if missing := set(answer.must_cite) - set(fingerprints(case)):
        problems.append(f"SOURCES.md has no fingerprint for {sorted(missing)}")
    if repo.commit not in (case / "SOURCES.md").read_text("utf-8"):
        problems.append("SOURCES.md does not name the pinned commit")
    return problems


def changed_since_approval(root: Path, locked: dict[str, str]) -> list[str]:
    """Approved cases that are no longer what was approved."""

    def same(name: str, digest: str) -> bool:
        try:
            return answer_hash(root / name) == digest
        except FileNotFoundError:
            return False

    return sorted(name for name, digest in locked.items() if not same(name, digest))


def awaiting_review(root: Path, locked: dict[str, str]) -> list[str]:
    """Cases Rudra has not approved. They do not count towards EO-2's 40."""
    return sorted(set(case_ids(root)) - set(locked))
