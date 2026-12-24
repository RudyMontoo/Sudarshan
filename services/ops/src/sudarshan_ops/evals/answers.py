"""P2-3 — answers are written to disk the moment they arrive, because they cost money.

Asking the same question again with the same settings reads the saved answer. So a run
that stopped half-way continues, and a trial on two cases counts towards the full run.
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass
from pathlib import Path

from sudarshan_ops.evals.question import Question


@dataclass(frozen=True)
class Reply:
    text: str
    stop_reason: str
    input_tokens: int
    output_tokens: int  # thinking included: it is billed as output
    seconds: float


class AnswerFile:
    """One JSON object per line. `settings` is everything that can change an answer."""

    def __init__(self, path: Path, settings: str) -> None:
        self._path, self._settings = path, settings
        self._replies: dict[tuple[str, str], Reply] = {}
        if path.exists():
            for line in path.read_text("utf-8").splitlines():
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue  # the program died while writing this line
                key = (row["settings"], row["question_sha256"])
                self._replies[key] = Reply(**row["reply"])

    def get(self, question: Question) -> Reply | None:
        return self._replies.get((self._settings, question.sha256))

    def put(self, question: Question, reply: Reply) -> None:
        self._replies[self._settings, question.sha256] = reply
        row = {
            "settings": self._settings,
            "question_sha256": question.sha256,
            "reply": asdict(reply),
        }
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with self._path.open("a", encoding="utf-8") as file:
            # The newline comes first, so a half-written line cannot spoil this one.
            file.write("\n" + json.dumps(row))
            file.flush()
            os.fsync(file.fileno())
