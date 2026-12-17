"""FI-4 — does the repo's code actually reach what the advisory names?

FI-4's three values: `proven` (a call site uses a symbol the advisory names),
`not_reachable` (the advisory names symbols and none are used), `unknown` (the advisory
names no symbol, or the language is unsupported). `not_reachable` is still delivered as
a low-priority issue, never dropped silently.

### Why "no call sites" is `unknown` and not `not_reachable`

Read literally, zero call sites satisfies FI-4's `not_reachable` ("names symbols, none
used"). It must not be read that way, because zero call sites has three causes that
this function cannot tell apart:

1. the repo genuinely does not use the symbol;
2. the language has no extractor — P1-8 ships Python and JS only;
3. **the package name did not match** — P1-8 stores the raw import root in
   `call_site.package` (`yaml`) while `dependency.package` holds the normalised
   distribution name (`pyyaml`). ROADMAP **P1-9c** closed this for its small, verified
   table of known mismatches (`import_map.py`, consulted in `matching.py`); an import
   root outside that table still has no mapping.

Only (1) is `not_reachable`. Since (2) and (3) are indistinguishable from it here, and
since `not_reachable` reads downstream as "we checked and this repo is fine" — lowering
the rank and the delivery priority of a genuinely vulnerable repo — the honest answer is
`unknown`. This is Rudra's condition (2) for this task, and it is why `checked` is on
the result: a human and FI-5 both need to tell "checked and clear" from "never checked".
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum


class Reachability(StrEnum):
    """FI-4's three values, exactly."""

    proven = "proven"
    not_reachable = "not_reachable"
    unknown = "unknown"


@dataclass(frozen=True)
class CallSite:
    """One row of `call_site` (`docs/ARCHITECTURE.md`, DT-5).

    `symbol` is fully qualified, as DT-5 requires (`yaml.load`).
    """

    package: str
    symbol: str
    file: str
    line: int


@dataclass(frozen=True)
class ReachabilityResult:
    """A verdict plus the evidence for it."""

    verdict: Reachability
    #: Only the call sites that matched — never the whole list. Quoting a repo's
    #: `yaml.safe_load` as evidence for a `yaml.load` advisory would mislead a reviewer.
    call_sites: tuple[CallSite, ...] = ()

    @property
    def checked(self) -> bool:
        """Did we actually look, and find something to look at?

        False means the verdict rests on absent evidence (unsupported language, a
        P1-9c name mismatch, or an advisory that names no symbol).
        """
        return self.verdict in {Reachability.proven, Reachability.not_reachable}

    @property
    def delivered(self) -> bool:
        """FI-4: every verdict is delivered. `not_reachable` becomes a low-priority
        issue; it is never a reason to drop the match."""
        return True


def _matches(advisory_symbol: str, call_site_symbol: str) -> bool:
    """Does this call site use the symbol the advisory names?

    DT-5 always stores the fully-qualified form (`yaml.load`), while advisories name
    either the qualified symbol or the bare function (`load`). Comparing the two
    literally would miss every advisory of the second kind, so a bare name matches the
    last dotted segment. Matching on *any* segment would be too loose — an advisory
    about `yaml` would then match `json.yaml_compat`.
    """
    advisory = advisory_symbol.strip()
    if not advisory:
        return False
    if advisory == call_site_symbol:
        return True
    if "." in advisory:
        # Qualified both sides: allow the call site to carry a longer prefix
        # (`pkg.mod.load` matches an advisory's `mod.load`).
        return call_site_symbol.endswith(f".{advisory}")
    return call_site_symbol.rsplit(".", 1)[-1] == advisory


def reachability_of(
    symbols: Sequence[str], call_sites: Sequence[CallSite]
) -> ReachabilityResult:
    """FI-4: classify this (event, repo) pair's reachability.

    `call_sites` must already be narrowed to the package in question; this function
    does not do the lookup, so that the P1-9c name problem lives in exactly one place
    (`matching.py`) rather than being re-implemented per caller.
    """
    named = [s for s in symbols if s.strip()]
    if not named:
        # The common case: most advisories name no symbol at all.
        return ReachabilityResult(Reachability.unknown)

    if not call_sites:
        # See the module docstring: indistinguishable from an unsupported language or
        # a P1-9c name mismatch, so it is an absence of evidence, not evidence of
        # absence.
        return ReachabilityResult(Reachability.unknown)

    hits = tuple(
        site
        for site in call_sites
        if any(_matches(symbol, site.symbol) for symbol in named)
    )
    if hits:
        return ReachabilityResult(Reachability.proven, hits)
    return ReachabilityResult(Reachability.not_reachable)
