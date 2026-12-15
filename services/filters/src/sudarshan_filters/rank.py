"""FI-5 — the rank score, and the breakdown recorded with it.

FI-5: "Rank score = weights over: on KEV (1.0), EPSS percentile, severity, reachability
(`proven` > `unknown` > `not_reachable`), runtime vs dev scope, trust. Weights in
config; recorded per item."

Two gaps the spec left, settled with Rudra this session (task log §7):

**The EPSS input is the raw probability** (decision 1). `CanonicalEvent` has `epss:
float | None` and no percentile — PROP-010 is approved to drop that word from SM-2 —
and SM-7, ADR-004 and `docs/EVENT_MODEL.md` §Lanes already route on the raw value.

**The formula is a normalised weighted sum** (decision 4): `Σ(wᵢ·sᵢ) / Σwᵢ`, every
signal mapped into 0..1 first. Normalising is what makes `match.rank real` mean the
same thing on two different events, so a human can sort a mixed queue; an unnormalised
sum silently changes meaning whenever a weight is retuned. The alternative considered
and rejected was a KEV short-circuit to 1.0, which ties every known-exploited item at
the top and destroys ordering exactly where ordering matters most.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, fields

from sudarshan_common.models import Severity

from sudarshan_filters.reachability import Reachability

ENV_PREFIX = "SUDARSHAN_FILTER_WEIGHT_"

#: FI-5's ordering, as numbers. `unknown` deliberately sits between `proven` and
#: `not_reachable` — that gap is what stops an unanalysable repo (an unsupported
#: language, a P1-9c name mismatch) from being ranked as though we had checked it.
_REACHABILITY_SCORE = {
    Reachability.proven: 1.0,
    Reachability.unknown: 0.5,
    Reachability.not_reachable: 0.1,
}

_SEVERITY_SCORE = {
    Severity.low: 0.25,
    Severity.medium: 0.5,
    Severity.high: 0.75,
    Severity.critical: 1.0,
}

#: DT-3 records scope. A dev-only dependency is not in the shipped product, but a
#: compromised test runner still executes in CI, so it is lower priority, not zero.
_SCOPE_SCORE = {"runtime": 1.0, "dev": 0.25}


@dataclass(frozen=True)
class Weights:
    """FI-5's "weights in config".

    The defaults encode the ordering FI-5 implies by listing KEV first: being
    known-exploited outweighs any single other signal. They are deliberately round
    numbers — P1-11 measures the real funnel and retunes them, and a number that looks
    precise before it has been measured invites false confidence.
    """

    kev: float = 3.0
    epss: float = 2.0
    severity: float = 2.0
    reachability: float = 1.5
    scope: float = 1.0
    trust: float = 0.5

    def __post_init__(self) -> None:
        for field in fields(self):
            value = getattr(self, field.name)
            if value < 0:
                # A negative weight inverts a signal — a "critical" would rank below a
                # "low" — and breaks the 0..1 guarantee everything downstream sorts on.
                raise ValueError(
                    f"{ENV_PREFIX}{field.name.upper()} must be >= 0, got {value}"
                )
        if self.total == 0:
            raise ValueError("at least one weight must be non-zero, or every rank is 0")

    @property
    def total(self) -> float:
        return float(sum(float(getattr(self, f.name)) for f in fields(self)))

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> Weights:
        """Read `SUDARSHAN_FILTER_WEIGHT_<SIGNAL>` over the defaults.

        A malformed value raises rather than falling back: a typo'd weight that
        silently reverts to the default is a ranking change that appears in no diff
        and no log, and would then be debugged against the wrong numbers.
        """
        values: dict[str, float] = {}
        for field in fields(cls):
            key = f"{ENV_PREFIX}{field.name.upper()}"
            if key not in env:
                continue
            try:
                values[field.name] = float(env[key])
            except ValueError as exc:
                raise ValueError(f"{key} must be a number, got {env[key]!r}") from exc
        return cls(**values)


@dataclass(frozen=True)
class RankedScore:
    """FI-5's "recorded per item": the number, and what produced it.

    A rank nobody can explain is a rank nobody can tune. The breakdown is what P1-11
    reads when it measures the real funnel and what a reviewer reads when they
    disagree with an ordering.
    """

    value: float
    breakdown: dict[str, float]


def rank(
    *,
    exploited: bool,
    epss: float | None,
    severity: Severity | None,
    reachability: Reachability,
    scope: str,
    trust: float,
    weights: Weights | None = None,
) -> RankedScore:
    """FI-5: score this match in 0..1, with its breakdown."""
    weights = weights or Weights()

    signals = {
        "kev": 1.0 if exploited else 0.0,
        # `None` is a neutral 0, not an invented midpoint: most events carry no EPSS
        # score at all, and guessing 0.5 for them would outrank a real measured 0.3.
        "epss": _clamp(epss if epss is not None else 0.0),
        "severity": _SEVERITY_SCORE.get(severity, 0.0) if severity else 0.0,
        "reachability": _REACHABILITY_SCORE[reachability],
        "scope": _SCOPE_SCORE.get(scope, _SCOPE_SCORE["dev"]),
        "trust": _clamp(trust),
    }

    weighted = sum(getattr(weights, name) * value for name, value in signals.items())
    return RankedScore(value=weighted / weights.total, breakdown=signals)


def _clamp(value: float) -> float:
    """`epss` and `trust` are declared 0..1; a source that violates that must not be
    able to push a rank outside the range the rest of the system sorts on."""
    return max(0.0, min(1.0, value))
