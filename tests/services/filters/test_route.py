"""FI-6 — which lane of work does this match become?

FI-6: a fixed version exists and the bump is patch/minor and reachability is not
"needs a code change" → `work.bump`; a major bump, no fix, or an advisory needing a
code change → `work.judge`; non-code event types → `work.notice`.

"Needs a code change" is not a value of FI-4's reachability enum and no frozen field
carries it (task log §8 UNKNOWN-5). Per Rudra's answer this session, v1 decides it from
the five signals that genuinely exist — `malicious_package`, no `fixed`, a major bump,
a transitive-only dependency, `pinned=false` — and defers the rest to the Impact
Reasoner in Phase 2 rather than inventing a detector.

Each of the five triggers gets its own test, and the negative (a plain patch/minor bump
with a fixed version must reach `bump`, not `judge`) gets one too, both at Rudra's
explicit request this session. The negative is the one that actually protects
ADR-006's economics: if everything drifts into `judge`, the LLM bill is the $179k row,
not the $22k one.
"""

from __future__ import annotations

from sudarshan_common.models import EventType
from sudarshan_filters.route import Route, route_for
from sudarshan_filters.versions import BumpKind


def decide(
    *,
    event_type: EventType = EventType.vulnerability,
    fixed: str | None = "6.0.1",
    bump: BumpKind | None = BumpKind.patch,
    pinned: bool = True,
    direct: bool = True,
) -> Route:
    return route_for(
        event_type=event_type, fixed=fixed, bump=bump, pinned=pinned, direct=direct
    )


# ------------------------------------------------- the negative case (Rudra's request)


def test_fi6_a_patch_bump_with_a_fixed_version_routes_to_bump_not_judge() -> None:
    assert decide(bump=BumpKind.patch) is Route.bump


def test_fi6_a_minor_bump_with_a_fixed_version_routes_to_bump_not_judge() -> None:
    assert decide(bump=BumpKind.minor) is Route.bump


# ------------------------------------------------------ the five triggers, one each


def test_fi6_trigger_malicious_package_routes_to_judge() -> None:
    """A malicious package is removed or replaced, never version-bumped: npm's
    `node-ipc` protestware is the worked example in `docs/EVENT_MODEL.md`. A template
    bump would "fix" it by moving to another release of the same hostile package."""
    assert decide(event_type=EventType.malicious_package) is Route.judge


def test_fi6_trigger_no_fixed_version_routes_to_judge() -> None:
    """spec 03 §Edge cases: "No `fixed` version → `work.judge`". There is nothing for
    a template to bump *to*."""
    assert decide(fixed=None) is Route.judge


def test_fi6_trigger_a_major_bump_routes_to_judge() -> None:
    """FI-6 names this one directly. A major bump is a breaking change by the
    ecosystem's own definition, so it needs judgment, not a template."""
    assert decide(bump=BumpKind.major) is Route.judge


def test_fi6_trigger_a_transitive_only_dependency_routes_to_judge() -> None:
    """spec 03 §Edge cases: "Transitive-only dependency → route `judge` (fix may need
    a parent bump or override)". The vulnerable package is not in any manifest this
    repo controls, so there is no line for a template to edit."""
    assert decide(direct=False) is Route.judge


def test_fi6_trigger_an_unpinned_dependency_routes_to_judge() -> None:
    """Task log §7 decisions 3 and 7: `pinned=false` is this system's "possibly
    affected", and a possibly-affected repo must not be bumped on a guess."""
    assert decide(pinned=False) is Route.judge


# ---------------------------------------------------------------- undecidable bump


def test_fi6_an_unknown_bump_kind_routes_to_judge() -> None:
    """`bump_kind` returns `None` when it cannot parse the pair (condition 2). The
    safe direction for "cannot tell" is the expensive lane, not the cheap one."""
    assert decide(bump=None) is Route.judge


# ------------------------------------------------------------ precedence between them


def test_fi6_a_judge_trigger_wins_over_an_otherwise_bumpable_match() -> None:
    """Every trigger is a veto on `bump`, so their order must not matter."""
    assert decide(event_type=EventType.malicious_package, bump=BumpKind.patch) is (
        Route.judge
    )
    assert decide(direct=False, bump=BumpKind.patch) is Route.judge
    assert decide(pinned=False, bump=BumpKind.patch) is Route.judge


# ----------------------------------------------------------------------- FI-6 notice


def test_fi6_a_non_code_event_type_routes_to_notice() -> None:
    """FI-6's third branch. v1 has no event type that reaches it — `vulnerability`
    and `malicious_package` are both package-subject — so this asserts the branch
    exists and is correct for the v2 types that will use it (`vendor_outage`,
    `ownership_change`, `regulation`, `sanctions`), rather than pretending v1
    produces one.
    """
    for event_type in (
        EventType.ownership_change,
        EventType.vendor_outage,
        EventType.regulation,
        EventType.sanctions,
        EventType.traffic_surge,
    ):
        assert decide(event_type=event_type) is Route.notice


def test_fi6_every_route_is_one_of_the_three_the_spec_declares() -> None:
    """The topics are frozen (RULEBOOK §2). A fourth route would be a silent new
    topic that Redpanda would auto-create and no consumer would read."""
    assert {r.value for r in Route} == {"bump", "judge", "notice"}
