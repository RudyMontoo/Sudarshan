"""CVSS v3.x base scores, for SM-1's `RawReport.severity` and `cvss`.

OSV records carry a CVSS **vector string** (`severity: [{"type": "CVSS_V3", "score":
"CVSS:3.1/AV:N/…"}]`), while `RawReport` wants a number and one of four labels. The gap
has to be closed somewhere, and it is closed here rather than by a dependency, because
the base-score equations are a short published formula and this keeps the Sensor Mesh's
runtime dependency list at one.

Every weight and every equation below comes from the CVSS v3.1 specification document
(https://www.first.org/cvss/v3.1/specification-document §7.1 and the metric tables), and
`tests/services/sensor_mesh/test_cvss.py` checks the result against 27 of FIRST's own
worked examples (https://www.first.org/cvss/v3.1/examples). The round-up rule and the
privileges-required-under-scope-changed values were cross-checked against the Red Hat
`cvss` library's documentation (Context7 `/redhatproductsecurity/cvss`).

Only v3.0 and v3.1 are scored. A v2 vector has no version prefix and different
metrics; a v4 vector is scored from a lookup table, not this equation. Both give
`None` — no number is better than one computed with the wrong formula, and a wrong
severity is what decides SM-7's critical lane.
"""

from __future__ import annotations

from decimal import ROUND_CEILING, Decimal

from sudarshan_common.models import Severity

# Metric weights, CVSS v3.1 specification §7.4 (Base metric tables).
ATTACK_VECTOR = {"N": "0.85", "A": "0.62", "L": "0.55", "P": "0.2"}
ATTACK_COMPLEXITY = {"L": "0.77", "H": "0.44"}
# Privileges Required is the one metric whose weight depends on another: Scope.
PRIVILEGES_REQUIRED_UNCHANGED = {"N": "0.85", "L": "0.62", "H": "0.27"}
PRIVILEGES_REQUIRED_CHANGED = {"N": "0.85", "L": "0.68", "H": "0.5"}
USER_INTERACTION = {"N": "0.85", "R": "0.62"}
IMPACT_METRIC = {"H": "0.56", "L": "0.22", "N": "0"}
SCOPE = ("U", "C")

MANDATORY = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
V3_PREFIXES = ("CVSS:3.0/", "CVSS:3.1/")

_TEN = Decimal("10")


def _round_up(value: Decimal) -> Decimal:
    """CVSS v3.1's Roundup: the smallest 1-decimal-place number >= the input."""
    return value.quantize(Decimal("0.1"), rounding=ROUND_CEILING)


def _metrics(vector: str) -> dict[str, str] | None:
    """`{"AV": "N", …}` for a well-formed v3 vector, else `None`.

    Temporal and environmental metrics (`E`, `RL`, `RC`, `CR`, `M*`, …) may be
    present and are ignored: this computes the **base** score, which is what OSV's
    `severity` entries carry and what `RawReport.cvss` means.
    """
    if not vector.startswith(V3_PREFIXES):
        return None
    metrics: dict[str, str] = {}
    for part in vector.split("/")[1:]:
        name, separator, value = part.partition(":")
        if not separator or not name or not value:
            return None
        if name in metrics:
            # A repeated metric is an ambiguous vector, not a vector with a winner.
            return None
        metrics[name] = value
    if any(name not in metrics for name in MANDATORY):
        return None
    if metrics["S"] not in SCOPE:
        return None
    return metrics


def base_score(vector: str) -> float | None:
    """The CVSS v3.x base score for `vector`, or `None` if it cannot be scored."""
    metrics = _metrics(vector)
    if metrics is None:
        return None

    scope_changed = metrics["S"] == "C"
    privileges = (
        PRIVILEGES_REQUIRED_CHANGED if scope_changed else PRIVILEGES_REQUIRED_UNCHANGED
    )
    try:
        attack_vector = Decimal(ATTACK_VECTOR[metrics["AV"]])
        attack_complexity = Decimal(ATTACK_COMPLEXITY[metrics["AC"]])
        privileges_required = Decimal(privileges[metrics["PR"]])
        user_interaction = Decimal(USER_INTERACTION[metrics["UI"]])
        confidentiality = Decimal(IMPACT_METRIC[metrics["C"]])
        integrity = Decimal(IMPACT_METRIC[metrics["I"]])
        availability = Decimal(IMPACT_METRIC[metrics["A"]])
    except KeyError:
        # A value outside the spec's domain, e.g. `AV:Q`.
        return None

    # ISS = 1 - [ (1 - C) x (1 - I) x (1 - A) ]
    iss = Decimal(1) - (
        (Decimal(1) - confidentiality)
        * (Decimal(1) - integrity)
        * (Decimal(1) - availability)
    )
    if scope_changed:
        impact = (
            Decimal("7.52") * (iss - Decimal("0.029"))
            - Decimal("3.25") * (iss - Decimal("0.02")) ** 15
        )
    else:
        impact = Decimal("6.42") * iss

    if impact <= 0:
        return 0.0

    exploitability = (
        Decimal("8.22")
        * attack_vector
        * attack_complexity
        * privileges_required
        * user_interaction
    )
    total = impact + exploitability
    if scope_changed:
        total *= Decimal("1.08")
    return float(_round_up(min(total, _TEN)))


def severity_of(score: float) -> Severity | None:
    """CVSS v3.1 §5 qualitative rating scale, mapped onto `Severity`.

    None (= 0.0), Low (<= 3.9), Medium (<= 6.9), High (<= 8.9), Critical (> 8.9).
    `Severity` has no "none" member, so a 0.0 score carries no label rather than an
    invented one — the Filters treat a missing severity as "unknown", which is true.
    """
    if score <= 0.0:
        return None
    if score <= 3.9:
        return Severity.low
    if score <= 6.9:
        return Severity.medium
    if score <= 8.9:
        return Severity.high
    return Severity.critical
