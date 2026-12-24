"""EO-2 — the approved golden cases, split into what a model may see and what it may not.

`Case.event` and `Case.repo` become the question. `Case.expected` is the answer key, and
`Case.case_id` gives the answer away too (`…-not-affected`), so neither may reach a prompt.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from pydantic import BaseModel
from sudarshan_common.models import CanonicalEvent, Severity

CASE_FILES = ("event.json", "repo.json", "expected.json", "SOURCES.md")


class Dependency(BaseModel):
    ecosystem: str
    package: str
    version: str
    manifest_path: str
    direct: bool
    scope: str


class CallSite(BaseModel):
    symbol: str
    file: str
    line: int


class Repo(BaseModel):
    url: str
    commit: str
    dependencies: list[Dependency]
    call_sites: list[CallSite]


class Expected(BaseModel):
    relevant: bool
    reachable: Literal["proven", "not_reachable", "unknown"]
    severity: Severity | None
    must_cite: list[str]

    @property
    def affected(self) -> bool:
        return self.relevant and self.reachable == "proven"


@dataclass(frozen=True)
class Case:
    case_id: str
    event: CanonicalEvent
    repo: Repo
    expected: Expected


class GoldenSetError(Exception):
    """The golden set on disk is not the one that was approved."""


def _hash(folder: Path) -> str:
    digest = hashlib.sha256()
    for name in CASE_FILES:
        digest.update(hashlib.sha256((folder / name).read_bytes()).digest())
    return digest.hexdigest()


def load_approved_cases(root: Path) -> list[Case]:
    """Every case in `approved.json`. One that changed since its approval is an error."""
    approved: dict[str, str] = json.loads((root / "approved.json").read_text("utf-8"))
    cases = []
    for case_id, approved_hash in sorted(approved.items()):
        folder = root / case_id
        if _hash(folder) != approved_hash:
            raise GoldenSetError(f"{case_id} changed after it was approved")
        cases.append(
            Case(
                case_id=case_id,
                event=CanonicalEvent.model_validate_json(
                    (folder / "event.json").read_bytes()
                ),
                repo=Repo.model_validate_json((folder / "repo.json").read_bytes()),
                expected=Expected.model_validate_json(
                    (folder / "expected.json").read_bytes()
                ),
            )
        )
    return cases
