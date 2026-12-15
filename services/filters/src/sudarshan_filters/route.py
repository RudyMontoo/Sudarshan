"""FI-6 — which work topic does this match become?

FI-6: a fixed version exists, the bump is patch/minor, and reachability is not "needs a
code change" → `work.bump`; a major bump, no fix, or an advisory needing a code change →
`work.judge`; non-code event types → `work.notice`.

### "Needs a code change" has no v1 signal

It is not a value of FI-4's reachability enum and no frozen field carries it (task log
§8 UNKNOWN-5). Rudra's answer this session: decide it from the five signals that do
exist, and defer the rest to the Impact Reasoner in Phase 2 rather than inventing a
detector. The five are `malicious_package`, no `fixed`, a major bump, a transitive-only
dependency, and `pinned=false`.

The rejected alternative was "a non-empty `subject.symbols` means an API change". OSV
and GHSA name symbols for plain version bumps constantly, so that rule would push the
most bumpable matches — the `proven`, highest-value ones — into the expensive lane and
invert ADR-006's whole economic argument ($22k/million becomes $179k/million).

Every trigger is a **veto** on `bump` rather than a score, so their order cannot matter
and a new one cannot accidentally outrank an existing one.
"""

from __future__ import annotations

from enum import StrEnum

from sudarshan_common.eventlog import Topic
from sudarshan_common.models import EventType

from sudarshan_filters.versions import BumpKind

#: v1's two event types (`docs/EVENT_MODEL.md`): both are package-subject shaped and
#: both are code events. Everything else is v2/v3 and routes to `notice`.
CODE_EVENT_TYPES = frozenset({EventType.vulnerability, EventType.malicious_package})


class Route(StrEnum):
    """FI-6's three routes, exactly. A fourth would be a silent new topic that
    Redpanda auto-creates and no consumer reads (RULEBOOK §2 — topics are frozen)."""

    bump = "bump"
    judge = "judge"
    notice = "notice"

    @property
    def topic(self) -> Topic:
        """The event-log topic this route publishes to (spec 03 §Interfaces)."""
        return {
            Route.bump: Topic.work_bump,
            Route.judge: Topic.work_judge,
            Route.notice: Topic.work_notice,
        }[self]


def route_for(
    *,
    event_type: EventType,
    fixed: str | None,
    bump: BumpKind | None,
    pinned: bool,
    direct: bool,
) -> Route:
    """FI-6: `bump`, `judge` or `notice` for one (event, repo) match."""
    if event_type not in CODE_EVENT_TYPES:
        # FI-6's third branch. No v1 event type reaches it; the v2 types
        # (`vendor_outage`, `ownership_change`, `regulation`, `sanctions`) will.
        return Route.notice

    if event_type is EventType.malicious_package:
        # A malicious package is removed or replaced, never version-bumped: bumping
        # `node-ipc` would "fix" it by moving to another release of the same hostile
        # package.
        return Route.judge

    if fixed is None:
        # spec 03 §Edge cases: "No `fixed` version → `work.judge`". There is nothing
        # for a template to bump *to*.
        return Route.judge

    if not pinned:
        # Task log §7 decisions 3 and 7: `pinned=false` is this system's "possibly
        # affected", and a possibly-affected repo must not be bumped on a guess.
        return Route.judge

    if not direct:
        # spec 03 §Edge cases: "Transitive-only dependency → route `judge` (fix may
        # need a parent bump or override)". The package is in no manifest this repo
        # controls, so there is no line for a template to edit.
        return Route.judge

    if bump is None or bump is BumpKind.major:
        # `None` means `bump_kind` could not parse the pair (condition 2); major is a
        # breaking change by the ecosystem's own definition. Both need judgment.
        return Route.judge

    return Route.bump
