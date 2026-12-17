"""F0-8 — the shared event vocabulary, exactly as `docs/EVENT_MODEL.md` defines it.

Security flaws have CVE IDs; a domain sale, a vendor outage or a sanctions entry has no
standard format, so Sudarshan defines one. Collectors map their source into `RawReport`;
the dedup worker produces `CanonicalEvent`.

Two rules this module exists to enforce:

* **Every message on the event log is a model**, so a malformed payload is a
  `ValidationError` at the boundary rather than a `KeyError` three parts later.
* **`summary` and friends are untrusted text.** They are data, never instructions. Any
  path that puts them near a prompt wraps them in `<untrusted_event>` and everything
  coming back goes through `services/shield` (RULEBOOK §1.2, ADR-007).

Field optionality follows `docs/EVENT_MODEL.md` literally. A field the document gives a
default (`= []`, `= False`) is optional. A field written `X | None` with no default is
**required but nullable** — that is Pydantic's real behaviour for a bare `X | None`, and
inventing a default would silently change the `required` list of the exported JSON
schema, which is frozen (RULEBOOK §2).

Versions here are *stored*, never compared. Comparing them is FI's job, with `packaging`
for PyPI and `semver` for npm (ADR-003) — never as strings.
"""

from __future__ import annotations

import json
from datetime import date, datetime
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import BaseModel, Field, HttpUrl

__all__ = [
    "SCHEMA_DIR",
    "CanonicalEvent",
    "DomainSubject",
    "EventType",
    "Obligation",
    "PackageSubject",
    "RawReport",
    "RegulationSubject",
    "SanctionsSubject",
    "Severity",
    "SourceRef",
    "Subject",
    "VendorSubject",
    "VersionRange",
    "schema_documents",
    "write_schemas",
]


class EventType(StrEnum):
    """What kind of real-world event this is. Each comment is the release adding it."""

    vulnerability = "vulnerability"  # v1
    malicious_package = "malicious_package"  # v1
    ownership_change = "ownership_change"  # v2
    maintainer_signal = "maintainer_signal"  # v2
    vendor_outage = "vendor_outage"  # v2
    regulation = "regulation"  # v3
    sanctions = "sanctions"  # v3
    traffic_surge = "traffic_surge"  # v3


class Severity(StrEnum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class VersionRange(BaseModel):
    """One affected range: `introduced`, closed by either `fixed` or `last_affected`.

    All three are optional because an advisory may give an open-ended range, and because
    `EVENT_MODEL` does not say which of `fixed` / `last_affected` is mandatory. Nothing
    here parses or orders these strings; see the module docstring.
    """

    introduced: str | None = None
    fixed: str | None = None
    last_affected: str | None = None


class PackageSubject(BaseModel):
    """`vulnerability`, `malicious_package`, `maintainer_signal`."""

    kind: Literal["package"]
    ecosystem: Literal["pypi", "npm", "deb", "apk", "maven", "go"]
    name: str  # normalised per ecosystem
    ranges: list[VersionRange]
    symbols: list[str] = []  # affected functions/classes, if the advisory names them


class DomainSubject(BaseModel):
    """`ownership_change` for domains."""

    kind: Literal["domain"]
    domain: str
    change: Literal["registrant", "nameservers", "expiry", "content"]


class VendorSubject(BaseModel):
    """`vendor_outage`."""

    kind: Literal["vendor"]
    vendor: str
    services: list[str]
    status: Literal["degraded", "outage", "resolved"]


class Obligation(BaseModel):
    """One duty a regulation imposes, e.g. report within 24 hours."""

    type: str
    clock_hours: int | None = None
    applies_to: str


class RegulationSubject(BaseModel):
    """`regulation`."""

    kind: Literal["regulation"]
    jurisdiction: str
    instrument: str
    obligations: list[Obligation]
    effective_from: date


class SanctionsSubject(BaseModel):
    """`sanctions`."""

    kind: Literal["sanctions"]
    list_name: str
    entities: list[str]
    regions: list[str] = []


# Tagged by `kind`, so a payload with an unknown tag fails at the boundary with a clear
# error instead of being coerced into whichever member happens to validate first.
Subject = Annotated[
    PackageSubject
    | DomainSubject
    | VendorSubject
    | RegulationSubject
    | SanctionsSubject,
    Field(discriminator="kind"),
]


class SourceRef(BaseModel):
    """One source that reported an event, and how much it is trusted.

    `trust` is bounded because `EVENT_MODEL` writes the range (`0..1`) for the combined
    score; the per-source base values in its trust table all sit in the same range.
    """

    source: str
    source_id: str
    url: HttpUrl | None
    trust: float = Field(ge=0.0, le=1.0)
    # This source's own latest withdrawn signal (PROP-011, ROADMAP P1-9b). Per-source,
    # not per-cluster: the cluster-level `CanonicalEvent.withdrawn` is only set once
    # every row here is withdrawn, and a later, non-withdrawn report from this same
    # source clears it back to `None` (un-withdraw).
    withdrawn: datetime | None = None


class RawReport(BaseModel):
    """One source's view of one event.

    `summary` is **untrusted text** — see the module docstring. `injection_flags` is
    set by the Shield's input check at ingest (SM-9, GS-1); flags are recorded, never
    used to silently strip the text.
    """

    report_id: UUID  # ours, not the source's
    source: str  # "osv", "ghsa", "cisa_kev", "rdap", "statuspage:aws", ...
    source_id: str  # the source's own id
    source_url: HttpUrl | None
    fetched_at: datetime
    published_at: datetime | None
    event_type: EventType
    # CVE-…, GHSA-…, PYSEC-…, MAL-…; empty for non-CVE event types
    aliases: list[str] = []
    subject: Subject
    severity: Severity | None
    cvss: float | None
    epss: float | None  # probability of exploitation, if known
    exploited: bool = False  # e.g. listed on CISA KEV
    summary: str  # UNTRUSTED
    raw_uri: str  # full payload in object storage
    injection_flags: list[str] = []
    # OSV `withdrawn`, GHSA `withdrawn_at` (PROP-011, ROADMAP P1-9b). `None` here also
    # carries "not withdrawn (any more)" for a source that previously reported it.
    withdrawn: datetime | None = None


class CanonicalEvent(BaseModel):
    """One real-world event, after dedup merged every source's view of it (ADR-001).

    `lane` is a `Literal` rather than an enum because `EVENT_MODEL` writes it that way,
    and the exported JSON schema is frozen. ADR-004 makes the two lanes separate topics;
    SM-7 decides which one an event lands in.
    """

    event_id: UUID
    version: int  # bumps when a new report changes the facts (SM-8)
    event_type: EventType
    subject: Subject
    aliases: list[str]
    severity: Severity | None
    epss: float | None
    exploited: bool
    trust: float = Field(ge=0.0, le=1.0)  # combined over independent sources (SM-6)
    sources: list[SourceRef]
    lane: Literal["critical", "normal"]
    first_seen_at: datetime  # first public signal we saw; NFR-1's clock starts here
    updated_at: datetime
    # Set only when every row in `sources` is withdrawn (latest timestamp wins); a
    # partially-withdrawn cluster leaves this `None` (PROP-011, ROADMAP P1-9b). Reversed
    # (back to `None`) and re-published, with `version` bumped, the moment any one
    # source's later report un-withdraws it — `facts_changed` already detects the flip.
    withdrawn: datetime | None = None
    # Set on the *retired* side of a cluster merge (PROP-009 amendment 2, PROP-011):
    # the id the merge folded this event into. `None` for a survivor; never read back
    # off a stored row, because a retired row is deleted, not kept (SM-5) — this is
    # carried only on the one republished message that tells downstream parts to stop
    # tracking the old id.
    superseded_by: UUID | None = None


# ------------------------------------------------------------------- schema export
# `parents[2]` is `libs/sudarshan_common/`, so this resolves only in a source checkout.
# That is all it is for: regenerating the committed files. Nothing reads them at
# runtime, because runtime validation uses the models above.
SCHEMA_DIR = Path(__file__).resolve().parents[2] / "schemas"


def schema_documents() -> dict[str, dict[str, Any]]:
    """Filename → JSON Schema, for every model that travels on the event log.

    Only the two top-level messages get a file; `EventType`, `Severity` and the Subject
    union appear inside them as `$defs`, so exporting them separately would duplicate
    one definition in two places that could then disagree.
    """
    return {
        "raw_report.json": RawReport.model_json_schema(),
        "canonical_event.json": CanonicalEvent.model_json_schema(),
    }


def render_schema(schema: dict[str, Any]) -> str:
    """Stable text for a schema: sorted keys and a trailing newline, so diffs are
    real."""
    return json.dumps(schema, indent=2, sort_keys=True) + "\n"


def write_schemas(directory: Path | None = None) -> list[Path]:
    """Write every schema document. Returns the paths written, sorted."""
    target = SCHEMA_DIR if directory is None else directory
    target.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for filename, schema in sorted(schema_documents().items()):
        path = target / filename
        path.write_text(render_schema(schema), encoding="utf-8")
        written.append(path)
    return written


if __name__ == "__main__":  # pragma: no cover - the regeneration entry point
    for path in write_schemas():
        print(path)
