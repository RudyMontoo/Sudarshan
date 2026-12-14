"""SM-5 — many reports about one real-world event become one cluster (ADR-001 option D).

The ADR measured four options over 1M reports (`tests/design/_dedup.py`) and chose D:
union every alias id **and** the content fingerprint, but refuse a union that would put
two different ids of the same kind (CVE-x with CVE-y) in one cluster, and send the
refusal to review. 41 duplicates left, 54 wrong merges, 552 refusals, ~294k reports/s.

Two things here are not in the ADR's simulation, because its dataset has one package per
vulnerability and real advisories do not:

**Alias nodes are namespaced by subject.** P1-2 publishes one `RawReport` per affected
package (SM-3 keys `events.raw` by subject), so one CVE affecting `requests` and
`urllib3` arrives as two reports sharing an alias. Unioning on the bare alias would
merge them into one cluster, and a `CanonicalEvent` has exactly one `subject` — so one
of the two packages would silently vanish, and with it every repo that depends on it.
The node id is therefore `{subject key}#{alias}`: dedup across *sources* for one package
still works, dedup across *packages* never happens. The conflict guard is unaffected,
since two CVEs can still collide inside one package.

**One fingerprint node per range**, not one per report (Rudra's answer, P1-5 cards).
`PackageSubject.ranges` is a list; ADR-001's fingerprint is a single range. A report
listing three ranges contributes three fingerprint nodes, so an ID-less report matching
any one of them finds the cluster.

Nothing here parses or compares a version string — it only concatenates them (RULEBOOK
gotcha: versions are compared with `packaging`/`semver`, which is FI's job, never here).
"""

from __future__ import annotations

from dataclasses import dataclass

from sudarshan_common.models import (
    EventType,
    PackageSubject,
    RawReport,
    Subject,
    VersionRange,
)

from sudarshan_sensor_mesh.keys import subject_key
from sudarshan_sensor_mesh.stores import FINGERPRINT_KIND, DedupStore

__all__ = [
    "FINGERPRINT_KIND",
    "Resolution",
    "UnionRefused",
    "alias_kind",
    "alias_node",
    "fingerprint",
    "local_id",
    "report_nodes",
    "resolve",
]

# Separates the subject namespace from the alias in a node id. Neither a subject key
# (`pypi:requests`, `npm:@scope/pkg`, `go:example.com/m`) nor an advisory id contains
# one, in any of `PackageSubject.ecosystem`'s six ecosystems.
NAMESPACE_SEPARATOR = "#"


def alias_kind(alias: str) -> str:
    """The id's kind, which is its prefix: `CVE-2026-1` → `cve`.

    ADR-001's guard is "two different ids of the same kind", and the kind is exactly
    what the prefix says: a real vulnerability has one CVE, one GHSA and one OSV id.
    """
    prefix = alias.split("-", 1)[0].strip().lower()
    return prefix or "unknown"


def normalise_alias(alias: str) -> str:
    """Advisory ids are case-insensitive in practice; the node id must not be."""
    return alias.strip().upper()


def alias_node(subject: Subject, alias: str) -> str:
    """`{subject key}#{alias}` — see the module docstring on why this is namespaced."""
    return f"{subject_key(subject)}{NAMESPACE_SEPARATOR}{normalise_alias(alias)}"


def local_id(node: str) -> str:
    """The alias back out of a node id, for a human-readable refusal."""
    _, separator, alias = node.partition(NAMESPACE_SEPARATOR)
    return alias if separator else node


def fingerprint(
    event_type: EventType, subject: Subject, version_range: VersionRange | None
) -> str:
    """ADR-001's content fingerprint: `(type, subject key, introduced, fixed)`.

    `last_affected` joins them because `VersionRange` carries it as the alternative to
    `fixed` (`docs/EVENT_MODEL.md`), and two advisories that close a range differently
    are not describing the same range. The event type leads, so a `malicious_package`
    report can never be attached to a `vulnerability` cluster on range alone.

    Readable rather than hashed: a fingerprint turns up in `review.queue` refs and in
    `dedup_fingerprint` rows, and a human has to be able to tell what it meant.
    """
    introduced = "" if version_range is None else (version_range.introduced or "")
    fixed = "" if version_range is None else (version_range.fixed or "")
    last_affected = "" if version_range is None else (version_range.last_affected or "")
    return (
        f"fp:{event_type.value}:{subject_key(subject)}:"
        f"{introduced}|{fixed}|{last_affected}"
    )


def report_nodes(report: RawReport) -> list[tuple[str, str]]:
    """Every `(node id, kind)` this report asserts belong together.

    Aliases first, so `resolve` can anchor on an id when the report has one; then one
    fingerprint node per affected range.
    """
    nodes: list[tuple[str, str]] = []
    seen: set[str] = set()

    for alias in report.aliases:
        if not alias.strip():
            continue
        node = alias_node(report.subject, alias)
        if node not in seen:
            seen.add(node)
            nodes.append((node, alias_kind(alias)))

    subject = report.subject
    ranges: list[VersionRange | None] = (
        list(subject.ranges) if isinstance(subject, PackageSubject) else []
    )
    if not ranges:
        # A subject with no range still has a fingerprint — type plus subject — so an
        # event with no version information is still an event and can still be deduped.
        ranges = [None]
    for version_range in ranges:
        node = fingerprint(report.event_type, subject, version_range)
        if node not in seen:
            seen.add(node)
            nodes.append((node, FINGERPRINT_KIND))

    return nodes


@dataclass(frozen=True)
class UnionRefused:
    """One union ADR-001's conflict guard refused. Destined for `review.queue`."""

    kind: str
    left_id: str
    right_id: str

    @property
    def reason(self) -> str:
        return (
            f"refused union: two different {self.kind} ids would share one cluster "
            f"({self.left_id}, {self.right_id})"
        )

    @property
    def refs(self) -> list[str]:
        return sorted({self.left_id, self.right_id})


@dataclass(frozen=True)
class Resolution:
    """Where a report landed.

    `root` is `None` only for an unplaceable ID-less report: it matches more than one
    cluster's fingerprint and there is no honest way to pick (spec 01 §Edge cases).
    """

    root: str | None
    fingerprints: tuple[str, ...]
    refusals: tuple[UnionRefused, ...] = ()
    ambiguous: tuple[str, ...] = ()
    # Roots that stopped being roots because of *this* report's unions. Each one may
    # already have produced a `CanonicalEvent`, and the worker has to fold those into
    # the survivor rather than strand them (SM-5's "one event per real-world event").
    merged_roots: tuple[str, ...] = ()


def _union_guarded(store: DedupStore, left: str, right: str) -> UnionRefused | None:
    """Union `left` and `right`'s clusters unless they disagree about an id."""
    left_root, right_root = store.find(left), store.find(right)
    if left_root == right_root:
        return None

    left_tags, right_tags = store.kinds_of(left_root), store.kinds_of(right_root)
    for kind in sorted(left_tags.keys() & right_tags.keys()):
        if left_tags[kind] != right_tags[kind]:
            return UnionRefused(
                kind=kind,
                left_id=local_id(left_tags[kind]),
                right_id=local_id(right_tags[kind]),
            )

    store.link(left_root, right_root)
    return None


def resolve(store: DedupStore, report: RawReport) -> Resolution:
    """Place one report in a cluster, refusing unions ADR-001's guard forbids."""
    nodes = report_nodes(report)
    fingerprints = tuple(node for node, kind in nodes if kind == FINGERPRINT_KIND)
    has_alias = any(kind != FINGERPRINT_KIND for _, kind in nodes)

    if not has_alias:
        # ADR-001 option C's rule, kept in D: an ID-less report joins a cluster only if
        # its fingerprint points at exactly one. Checked *before* anything is added,
        # because adding its fingerprint nodes would itself merge the candidates.
        candidates = sorted(
            {
                root
                for node in fingerprints
                if (root := store.fingerprint_root(node)) is not None
            }
        )
        if len(candidates) > 1:
            return Resolution(
                root=None, fingerprints=fingerprints, ambiguous=tuple(candidates)
            )

    # The roots that existed *before* this report, so a cluster it merges away can be
    # told from a node it has just created. Taken before any `add`, because `add` makes
    # a new node its own root and would otherwise look like a pre-existing cluster.
    established = {store.find(node) for node, _kind in nodes if store.known(node)}

    for node, kind in nodes:
        store.add(node, kind)

    anchor = nodes[0][0]
    refusals: list[UnionRefused] = []
    for node, _kind in nodes[1:]:
        refusal = _union_guarded(store, anchor, node)
        if refusal is not None:
            refusals.append(refusal)

    root = store.find(anchor)
    for node in fingerprints:
        # Only the fingerprints that actually joined this cluster: when a union was
        # refused, the fingerprint stays with the cluster that already held it, and
        # overwriting the row would hand this report's rival the wrong content key.
        if store.find(node) == root:
            store.set_fingerprint(node, root)

    return Resolution(
        root=root,
        fingerprints=fingerprints,
        refusals=tuple(refusals),
        # A root that is no longer its own parent has been absorbed by this report's
        # unions. Asked this way rather than tracked through `link`, because a *refused*
        # union leaves the other cluster's root standing — and reporting that as merged
        # would have the worker delete a live event (the guard's whole purpose).
        merged_roots=tuple(
            sorted(r for r in established if r != root and store.find(r) != r)
        ),
    )
