"""FI-4 — does this repo's code actually reach what the advisory names?

FI-4's three values: `proven` (a call site uses a symbol the advisory names),
`not_reachable` (the advisory names symbols and none are used), `unknown` (the
advisory names no symbol, or the language is unsupported).

The load-bearing rule here is Rudra's condition (2): a *name mismatch* must degrade to
`unknown`, never to `not_reachable`. That matters because ROADMAP **P1-9c** is still
open — P1-8 stores the raw Python import root in `call_site.package` (`yaml`) while
`dependency.package` holds the normalised distribution name (`pyyaml`). Until P1-9c
lands, a `pyyaml` advisory finds zero call sites, and calling that `not_reachable`
would quietly demote a genuinely vulnerable repo on the strength of a naming bug.
"""

from __future__ import annotations

from pathlib import Path

from sudarshan_filters.reachability import CallSite, Reachability, reachability_of
from sudarshan_twin.call_sites import extract_call_sites
from sudarshan_twin.call_sites_javascript import extract as extract_javascript


def site(symbol: str, *, file: str = "app/loader.py", line: int = 12) -> CallSite:
    return CallSite(package="yaml", symbol=symbol, file=file, line=line)


# ------------------------------------------------------------------------- proven


def test_fi4_proven_when_a_call_site_uses_a_named_symbol() -> None:
    result = reachability_of(["yaml.load"], [site("yaml.load")])
    assert result.verdict is Reachability.proven


def test_fi4_proven_carries_the_call_sites_as_evidence() -> None:
    """The work-item payload quotes `call_sites[]`; FI-5 ranks on the verdict. A
    verdict with no evidence attached cannot be reviewed by a human."""
    sites = [site("yaml.load", file="app/loader.py", line=12)]
    result = reachability_of(["yaml.load"], sites)
    assert result.call_sites == tuple(sites)


def test_fi4_proven_reports_only_the_matching_call_sites() -> None:
    """A repo that calls both `yaml.safe_load` and `yaml.load` is proven *by the
    latter*; quoting the safe call as evidence would mislead the reviewer."""
    matching = site("yaml.load", line=12)
    result = reachability_of(["yaml.load"], [site("yaml.safe_load", line=4), matching])
    assert result.verdict is Reachability.proven
    assert result.call_sites == (matching,)


def test_fi4_proven_matches_an_unqualified_advisory_symbol() -> None:
    """Advisories name `load` as often as `yaml.load`; DT-5 always stores the
    fully-qualified form. Comparing the two literally would miss every such match."""
    result = reachability_of(["load"], [site("yaml.load")])
    assert result.verdict is Reachability.proven


# ------------------------------------------------------------------ not_reachable


def test_fi4_not_reachable_when_symbols_are_named_and_none_are_used() -> None:
    """The one case FI-4 allows: extraction clearly worked for this package (it found
    call sites) and none of them is what the advisory names."""
    result = reachability_of(["yaml.load"], [site("yaml.safe_load"), site("yaml.dump")])
    assert result.verdict is Reachability.not_reachable


def test_fi4_not_reachable_is_still_delivered_never_dropped() -> None:
    """FI-4: "`not_reachable` is still delivered as a low-priority issue, never
    dropped silently"."""
    result = reachability_of(["yaml.load"], [site("yaml.safe_load")])
    assert result.verdict is Reachability.not_reachable
    assert result.delivered is True


# ------------------------------------------------------------------------ unknown


def test_fi4_unknown_when_the_advisory_names_no_symbol() -> None:
    """Most advisories name none. This is the common case, not an error case."""
    result = reachability_of([], [site("yaml.load")])
    assert result.verdict is Reachability.unknown


def test_fi4_unknown_when_the_language_is_unsupported() -> None:
    """P1-8 ships Python and JS extractors only. A Go or Java repo yields no call
    sites at all, which is an absence of evidence, not evidence of absence."""
    result = reachability_of(["crypto.Sign"], [])
    assert result.verdict is Reachability.unknown


def test_p1_9c_an_import_root_that_is_not_the_distribution_name_yields_unknown() -> (
    None
):
    """ROADMAP P1-9c, and Rudra's condition (2), as an executable guard.

    The advisory is about the distribution `pyyaml`; the twin stored the import root
    `yaml`. Looking up call sites by distribution name therefore returns nothing. The
    answer must be `unknown` — never `not_reachable`, which would read as "we checked
    and this repo is fine" when what happened is that we never checked at all.
    """
    result = reachability_of(["yaml.load"], [])
    assert result.verdict is Reachability.unknown


def test_p1_9c_unknown_is_reported_as_unchecked_not_as_checked_and_clear() -> None:
    """A human reading the item has to be able to tell the two apart."""
    unchecked = reachability_of(["yaml.load"], [])
    checked = reachability_of(["yaml.load"], [site("yaml.safe_load")])
    assert unchecked.checked is False
    assert checked.checked is True


def test_fi4_unknown_when_the_advisory_names_only_blank_symbols() -> None:
    """`symbols: ["", "  "]` is a malformed advisory, not a symbol list."""
    result = reachability_of(["", "   "], [site("yaml.load")])
    assert result.verdict is Reachability.unknown


# ------------------------------------------------- DT-5 constructor calls, end to end


def test_dt5_fi4_a_vulnerable_new_beside_a_harmless_call_is_proven() -> None:
    """A repo with one harmless call the twin always found and one vulnerable `new` it
    used to miss.

    Finding *some* call of the package is what lets FI-4 say `not_reachable`, so the
    missed `new` did not degrade to `unknown`: it gave a wrong "checked and clear".
    """
    source = (
        b'const ws = require("ws");\n'
        b"ws.createWebSocketStream(socket);\n"
        b"new ws.Server({ port: 8080 });\n"
    )
    found = [
        CallSite(package=package, symbol=symbol, file="server.js", line=line)
        for package, symbol, line in extract_javascript(source)
    ]

    result = reachability_of(["ws.Server"], found)

    assert result.verdict is Reachability.proven
    assert [(s.symbol, s.line) for s in result.call_sites] == [("ws.Server", 3)]

    # What the twin stored before it read `new`: only the harmless call.
    before = [s for s in found if s.symbol != "ws.Server"]
    assert [s.symbol for s in before] == ["ws.createWebSocketStream"]
    assert reachability_of(["ws.Server"], before).verdict is Reachability.not_reachable


def test_dt5_fi4_a_vulnerable_typescript_file_beside_a_harmless_js_one_is_proven(
    tmp_path: Path,
) -> None:
    """The same wrong `not_reachable`, one level up: a whole `.ts` file was missed."""
    (tmp_path / "stream.js").write_text(
        'const ws = require("ws");\nws.createWebSocketStream(socket);\n'
    )
    (tmp_path / "server.ts").write_text(
        'import * as ws from "ws";\nconst s: ws.Server = new ws.Server({ port });\n'
    )
    found = [
        CallSite(package=r.package, symbol=r.symbol, file=r.file, line=r.line)
        for r in extract_call_sites(tmp_path)
    ]

    result = reachability_of(["ws.Server"], found)

    assert result.verdict is Reachability.proven
    assert [(s.file, s.line) for s in result.call_sites] == [("server.ts", 2)]
