"""The twin's rows, as Filters reads them.

Filters consumes `dependency` and `call_site` but must not import `sudarshan_twin`: the
two are separate services that talk through the event log and the database, never by
direct call (`docs/ARCHITECTURE.md` §Services). A shared dataclass here, plus the
Protocols in `lookup.py`, keeps that boundary while still letting mypy --strict check
that Filters reads the columns spec 02 §Tables actually declares.

The field set is exactly spec 02's `dependency` after PROP-012: the five frozen columns
from `docs/ARCHITECTURE.md` §Core data model plus `direct`, `scope`, `purl`, `pinned`
and `vendored`. `repo_id` is absent because the caller already knows which repo it
asked about.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Dependency:
    """One row of `dependency` (spec 02 §Tables + PROP-012).

    Frozen for the same reason the twin's own `DependencyRow` is: a row is a fact about
    one snapshot, and nothing in the decision path should be able to edit what the SBOM
    said on the way to deciding with it.
    """

    ecosystem: str
    package: str
    version: str
    manifest_path: str
    direct: bool
    scope: str  # 'runtime' | 'dev' (DT-3)
    purl: str
    pinned: bool  # false → the version came from a manifest range, no lockfile (FI-3)
    vendored: bool  # true → found under vendor/ or third_party/
