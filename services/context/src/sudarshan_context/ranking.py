"""CR-1 and CR-2 — lists of places, merged with reciprocal rank fusion and re-ranked."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Final

# The usual constant for reciprocal rank fusion. It keeps first place from outweighing
# everything: two lists that agree on second place beat one list's first.
RRF_K: Final = 60
TEST_FACTOR: Final = 0.5
FAR_FACTOR: Final = 0.8

_TEST_FOLDER = re.compile(
    r"(?:^|/)(?:tests?|testing|specs?|e2e|cypress|(?:__)?(?:tests|mocks|fixtures)(?:__)?)/",
    re.IGNORECASE,
)
_TEST_FILE = re.compile(
    r"(?:^|/)(?:test_[^/]*|tests?|conftest)\.\w+$|[._-](?:test|spec|cy)\.\w+$"
)


@dataclass(frozen=True, order=True)
class Hit:
    file: str
    line: int


def is_runtime(file: str) -> bool:
    return not (_TEST_FOLDER.search(file) or _TEST_FILE.search(file))


def fuse(lists: Iterable[Sequence[Hit]]) -> dict[Hit, float]:
    scores: dict[Hit, float] = {}
    for ranked in lists:
        for rank, hit in enumerate(dict.fromkeys(ranked), start=1):
            scores[hit] = scores.get(hit, 0.0) + 1 / (RRF_K + rank)
    return scores


def rerank(scores: Mapping[Hit, float], files_with_calls: set[str]) -> list[Hit]:
    """Best first. On a tie the earlier list wins: `scores` keeps `fuse`'s order."""

    def final(hit: Hit) -> float:
        score = scores[hit]
        if not is_runtime(hit.file):
            score *= TEST_FACTOR
        if files_with_calls and hit.file not in files_with_calls:
            score *= FAR_FACTOR
        return score

    return sorted(scores, key=lambda hit: -final(hit))
