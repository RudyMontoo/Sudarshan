"""P2-3 — the simple prompt that every later prompt has to beat.

It is deliberately plain: no examples, no staged questions, no retrieval. Improving it
is P2-4 and P2-7's work, and doing it here would hide what that work is worth.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass

from sudarshan_common.models import PackageSubject

from sudarshan_ops.evals.cases import Case
from sudarshan_ops.evals.evidence import (
    Fetch,
    advisory_text,
    code_around_calls,
    manifest_lines,
    redact_all,
)

PROMPT_VERSION = "baseline-1"
MAX_CALLS_LISTED = 100

SYSTEM = """\
You review whether a known problem in a software package affects one repository.

Answer with these fields:
- relevant: is an installed version inside the affected range?
- reachable: can this repository be harmed through the way it uses the package? For a \
malicious package, installing it is enough.
- severity: low, medium, high or critical when it is affected, otherwise null.
- confidence: from 0 to 1.
- evidence: the places that support your answer, each written as file:line.
"""


@dataclass(frozen=True)
class Safety:
    """The Shield's parts, handed in by whoever starts the run (CR-4, CR-5)."""

    notice: str
    wrap: Callable[[str], str]
    redact: Callable[[str], str]


@dataclass(frozen=True)
class Question:
    system: str
    user: str

    @property
    def sha256(self) -> str:
        return hashlib.sha256(f"{self.system}\0{self.user}".encode()).hexdigest()


def build_question(case: Case, fetch: Fetch, safety: Safety) -> Question:
    subject = case.event.subject
    if not isinstance(subject, PackageSubject):
        raise ValueError(f"{case.case_id} is not about a package")
    code, left_out = code_around_calls(case, fetch, safety.redact)
    calls = case.repo.call_sites
    # Everything a stranger wrote goes into the one block: the advisory, the code, and
    # also file and function names, which the owner of a repo chooses freely.
    manifests = manifest_lines(case, fetch, safety.redact)
    code_part = (
        f"MANIFEST LINES\n{manifests}\n\n"
        f"CODE AROUND CALLS ({left_out} calls not shown)\n{code}"
    )
    others = [
        f"ADVISORY\n{advisory_text(case, fetch)}",
        "INSTALLED\n"
        + "\n".join(
            f"{d.package} {d.version} in {d.manifest_path} "
            f"({'direct' if d.direct else 'brought in by another package'}, {d.scope})"
            for d in case.repo.dependencies
        ),
        f"CALLS FOUND ({len(calls)})\n"
        + "\n".join(f"{c.file}:{c.line} {c.symbol}" for c in calls[:MAX_CALLS_LISTED]),
    ]
    ranges = "; ".join(
        ", ".join(f"{k} {v}" for k, v in r.model_dump(exclude_none=True).items())
        for r in subject.ranges
    )
    facts = [
        f"Type: {case.event.event_type.value}",
        f"Package: {subject.name} ({subject.ecosystem})",
        f"Affected range: {ranges}",
        f"Severity in the advisory: {case.event.severity or 'not given'}",
        f"Used in real attacks: {'yes' if case.event.exploited else 'not known'}",
    ]
    block = safety.wrap(
        "\n\n".join([*(redact_all(part, safety.redact) for part in others), code_part])
    )
    return Question(
        system=f"{SYSTEM}\n{safety.notice}\n",
        user="\n".join(facts) + f"\n\n{block}",
    )
