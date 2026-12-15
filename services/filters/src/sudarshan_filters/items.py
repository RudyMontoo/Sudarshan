"""The work-item payload, exactly as spec 03 §Interfaces writes it.

```json
{"event_id":"…","event_version":2,"repo_id":"…","lane":"critical","rank":0.93,
 "route":"bump","manifests":["requirements.txt"],"installed":["5.3"],"fixed":"6.0.1",
 "bump_kind":"major","reachability":"proven",
 "call_sites":[{"file":"app/loader.py","line":12,"symbol":"yaml.load"}]}
```

A Pydantic model because everything on the event log is one (`.claude/rules/python.md`),
and because Forge, Context and Delivery all validate against this shape. Two fields are
additions this task had to make, both recorded in the task log:

- `pinned` — FI-3 requires the flag and the spec's example payload omits it. It is how
  "possibly affected" travels (task log §7 decision 3).
- `rank_breakdown` — FI-5's "recorded per item".

Both are additive with defaults, so nothing that already validates this payload breaks.
"""

from __future__ import annotations

from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field

from sudarshan_filters.matching import Match
from sudarshan_filters.reachability import CallSite


class CallSiteRef(BaseModel):
    """One call site, as the payload quotes it (file, line, symbol)."""

    file: str
    line: int
    symbol: str

    @classmethod
    def of(cls, site: CallSite) -> CallSiteRef:
        return cls(file=site.file, line=site.line, symbol=site.symbol)


class WorkItem(BaseModel):
    """One `(event, repo)` work item on `work.bump` / `work.judge` / `work.notice`."""

    event_id: UUID
    event_version: int
    repo_id: UUID
    lane: Literal["critical", "normal"]
    rank: float = Field(ge=0.0, le=1.0)
    route: Literal["bump", "judge", "notice"]
    manifests: list[str]
    installed: list[str]
    fixed: str | None
    bump_kind: Literal["patch", "minor", "major"] | None
    reachability: Literal["proven", "not_reachable", "unknown"]
    call_sites: list[CallSiteRef] = []
    #: FI-3's flag. False = "possibly affected": the version came from a manifest
    #: range, or the ecosystem's parser could not read it.
    pinned: bool = True
    #: FI-5's "recorded per item" — the signals behind `rank`.
    rank_breakdown: dict[str, float] = {}

    @classmethod
    def build(
        cls,
        *,
        event_id: UUID,
        event_version: int,
        lane: str,
        match: Match,
    ) -> WorkItem:
        """Project a `Match` into the payload. The `Match` stays the source of truth."""
        return cls(
            event_id=event_id,
            event_version=event_version,
            repo_id=match.repo_id,
            lane=lane,  # type: ignore[arg-type]
            rank=match.rank,
            route=match.route.value,
            manifests=list(match.manifests),
            installed=list(match.installed),
            fixed=match.fixed,
            bump_kind=match.bump.value if match.bump else None,
            reachability=match.reachability.verdict.value,
            call_sites=[CallSiteRef.of(s) for s in match.reachability.call_sites],
            pinned=match.pinned,
            rank_breakdown=dict(match.score.breakdown),
        )


class WithdrawItem(BaseModel):
    """FI-9's `work.withdraw` payload.

    Delivery's DH-8 closes open suggestions by `event_id`, so that is what this
    carries. `event_version` lets Delivery ignore a withdrawal that is older than the
    state it already acted on.
    """

    event_id: UUID
    event_version: int
    reason: Literal["withdrawn"] = "withdrawn"
