"""P2-4 — how many of the lines a right answer must cite does a ranking show?

Run by hand; pytest does not collect it. Offline: it reads repo archives and advisories
downloaded before (`<folder>/repos/<commit>.tar.gz`, `<folder>/osv/<id>.json`).
Archives are read in memory. Nothing is unpacked, imported or run.

    uv run python -m tests._measure_p2_4 <folder> [--group …]

Cases are split by a hash of the package name, so two cases about one flaw never sit on
both sides. Rules may be tuned on `tune` only, so that is the default. `held_out` is for
the final number.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import tarfile
from collections.abc import Iterable
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from urllib.parse import unquote

from sudarshan_common.models import PackageSubject
from sudarshan_context.budget import Budget, FactsTooLarge, estimate_tokens
from sudarshan_context.engine import Redact, build_pack
from sudarshan_context.pack import Call, ContextPack, Installed, Scanned
from sudarshan_ops.evals.cases import Case, load_approved_cases
from sudarshan_ops.evals.evidence import (
    LINES_AROUND,
    Fetch,
    _one_of_each_symbol_first,
    code_around_calls,
    manifest_lines,
    redact_all,
)
from sudarshan_shield.secret_scan import Gitleaks
from sudarshan_twin.sbom import is_pinned, is_vendored

from tests._golden import GOLDEN

BUDGETS = (1_000, 2_000, 4_000)
_MAX_SOURCE_BYTES = 1_000_000
_SKIPPED = {".git", "vendor", "third_party", "thirdparty", "vendored", "node_modules"}
_SHOWN = re.compile(r"(\d+): ")

Shown = set[str]  # "file:line"


def group_of(case: Case) -> str:
    assert isinstance(case.event.subject, PackageSubject)
    digest = hashlib.sha256(case.event.subject.name.encode()).digest()
    return "tune" if digest[0] % 2 == 0 else "held_out"


def needed_files(case: Case) -> set[str]:
    return {row.manifest_path for row in case.repo.dependencies} | {
        site.file for site in case.repo.call_sites
    }


def read_archive(path: Path, always: set[str]) -> dict[str, str]:
    """The text files of one snapshot, as the twin would see them."""
    files: dict[str, str] = {}
    with tarfile.open(path, "r|gz") as archive:
        for member in archive:
            name = member.name.partition("/")[2]
            if not member.isfile() or not name:
                continue
            skipped = _SKIPPED.intersection(name.split("/")[:-1])
            if name not in always and (skipped or member.size > _MAX_SOURCE_BYTES):
                continue
            handle = archive.extractfile(member)
            body = handle.read() if handle else b""
            if b"\0" not in body[:8_000]:
                files[name] = body.decode("utf-8", "replace")
    return files


def rendered_lines(text: str) -> Shown:
    shown: Shown = set()
    file = ""
    for line in text.split("\n"):
        if line.startswith("--- "):
            file = line[4:]
        elif match := _SHOWN.match(line):
            shown.add(f"{file}:{match[1]}")
    return shown


def _reader(case: Case, files: dict[str, str]) -> Fetch:
    """Answers the baseline's GitHub addresses from the archive."""

    def fetch(url: str) -> bytes:
        return files[unquote(url.split(f"/{case.repo.commit}/", 1)[1])].encode()

    return fetch


def baseline_question(case: Case, files: dict[str, str]) -> Shown:
    """What `baseline-1` shows today, with its own code and its own limits."""
    fetch = _reader(case, files)
    code, _ = code_around_calls(case, fetch, lambda text: text)
    return rendered_lines(manifest_lines(case, fetch, lambda text: text)) | (
        rendered_lines(code)
    )


def simple(case: Case, files: dict[str, str], budget: int) -> Shown:
    """The baseline's order under a budget: manifest places, then code around calls."""
    windows: list[tuple[str, Iterable[int]]] = []
    fetch = _reader(case, files)
    for place in sorted(
        rendered_lines(manifest_lines(case, fetch, lambda text: text)),
        key=lambda place: (place.rpartition(":")[0], int(place.rpartition(":")[2])),
    ):
        file, _, number = place.rpartition(":")
        windows.append((file, [int(number)]))
    for site in _one_of_each_symbol_first(case.repo.call_sites):
        windows.append(
            (site.file, range(site.line - LINES_AROUND, site.line + LINES_AROUND + 1))
        )
    shown: Shown = set()
    left = budget
    split = {file: files[file].split("\n") for file, _ in windows}
    for file, numbers in windows:
        lines = split[file]
        new = [
            n for n in numbers if 1 <= n <= len(lines) and f"{file}:{n}" not in shown
        ]
        # The same count as the engine's, or the two could not be compared.
        cost = sum(estimate_tokens(f"{n}: {lines[n - 1]}\n") for n in new)
        if cost > left:
            break
        left -= cost
        shown.update(f"{file}:{n}" for n in new)
    return shown


def ranked(
    case: Case, files: dict[str, str], advisory: str, redact: Redact, budget: int | None
) -> tuple[Shown, int]:
    """What the engine shows, and its size. Without a budget: the real limits."""

    def build(limits: Budget) -> ContextPack:
        return build_pack(
            item_id=case.case_id,
            event=case.event,
            advisory=advisory,
            installed=[
                Installed(
                    d.package,
                    d.version,
                    d.manifest_path,
                    d.direct,
                    d.scope,
                    is_pinned(d.manifest_path),
                    is_vendored(d.manifest_path),
                )
                for d in case.repo.dependencies
            ],
            calls=[Call(c.symbol, c.file, c.line) for c in case.repo.call_sites],
            files=files,
            redact=redact,
            budget=limits,
        )

    if budget is None:
        pack = build(Budget())
    else:
        # `simple` pays for its manifest lines, so the same lines are paid for here.
        facts = build(Budget(total=100_000, evidence=0, evidence_floor=0)).facts
        spent = sum(estimate_tokens(f.text) + 1 for f in facts if f.kind == "manifest")
        left = max(0, budget - spent)
        pack = build(Budget(total=100_000, evidence=left, evidence_floor=left))
    written: list[tuple[str, int, str]] = []
    for fact in pack.facts:
        if fact.kind == "manifest":
            texts = fact.text.split("\n")
            for n, text in zip(fact.lines, texts, strict=True):
                written.append((fact.file, n, text.partition(f":{n}: ")[2]))
    for snippet in pack.snippets:
        for n, text in enumerate(snippet.text.split("\n"), snippet.start_line):
            written.append((snippet.file, n, text))
    shown = set()
    for file, n, text in written:
        # A line that the scanner blanked is not shown, whatever its number says.
        original = files[file].split("\n")[n - 1]
        if text.replace("[CUT]", "").strip() in original and text.strip():
            shown.add(f"{file}:{n}")
    return shown, pack.token_estimate


@dataclass(frozen=True)
class Row:
    case_id: str
    group: str
    must_cite: list[str]
    shown: dict[str, list[str]]  # method -> the must_cite lines it shows
    text: dict[str, str]
    pack_tokens: int


def real_redactor() -> Redact:
    scanner = Gitleaks()

    def redact(text: str) -> Scanned:
        reasons: list[str] = []

        def piece(part: str) -> str:
            found = scanner.redact(part)
            reasons.extend([found.withheld] if found.withheld else [])
            return found.text

        clean = redact_all(text, piece)
        return Scanned(clean, reasons[0] if reasons else None)

    return redact


def measure(case: Case, folder: Path, scan: bool) -> Row:
    redact = real_redactor() if scan else Scanned
    files = read_archive(
        folder / f"repos/{case.repo.commit}.tar.gz", needed_files(case)
    )
    source = next(s.source_id for s in case.event.sources if s.source == "osv")
    osv = json.loads((folder / f"osv/{source}.json").read_text("utf-8"))
    advisory = f"{osv.get('summary', '')}\n\n{osv.get('details', '')}".strip()
    methods = {"baseline-1": baseline_question(case, files)}
    for budget in BUDGETS:
        methods[f"simple {budget}"] = simple(case, files, budget)
        methods[f"ranked {budget}"], _ = ranked(case, files, advisory, Scanned, budget)
    try:
        methods["whole pack 6000"], size = ranked(case, files, advisory, redact, None)
    except FactsTooLarge:
        methods["whole pack 6000"], size = set(), 0
    must = case.expected.must_cite
    text = {}
    for place in must:
        file, _, number = place.rpartition(":")
        text[place] = files[file].split("\n")[int(number) - 1].strip()[:110]
    return Row(
        case.case_id,
        group_of(case),
        must,
        {name: [p for p in must if p in shown] for name, shown in methods.items()},
        text,
        size,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--group", choices=["tune", "held_out", "all"], default="tune")
    parser.add_argument("--missing", metavar="METHOD", help="name the lines not shown")
    parser.add_argument(
        "--open-held-out", action="store_true", help="allow naming held-out lines"
    )
    parser.add_argument("--json", type=Path)
    parser.add_argument(
        "--scan", action="store_true", help="redact the whole pack with Gitleaks"
    )
    args = parser.parse_args()
    if (args.missing or args.json) and args.group != "tune" and not args.open_held_out:
        parser.error("this names held-out lines; after it they are no longer unseen")
    cases = [
        case
        for case in load_approved_cases(GOLDEN)
        if args.group in ("all", group_of(case))
    ]
    with ProcessPoolExecutor(max_workers=6) as pool:
        rows = list(
            pool.map(partial(measure, folder=args.folder, scan=args.scan), cases)
        )
    for group in ("tune", "held_out"):
        mine = [row for row in rows if row.group == group]
        if not mine:
            continue
        total = sum(len(row.must_cite) for row in mine)
        print(f"{group}: {len(mine)} cases, {total} lines")
        for method in mine[0].shown:
            found = sum(len(row.shown[method]) for row in mine)
            whole = sum(len(row.shown[method]) == len(row.must_cite) for row in mine)
            print(
                f"  {method:16} {found:3} lines {found / total:5.0%}"
                f"   every line: {whole} cases"
            )
        sizes = sorted(row.pack_tokens for row in mine)
        print(f"  pack size: middle {sizes[len(sizes) // 2]}, largest {sizes[-1]}")
        print(f"  refused, facts too large: {sizes.count(0)}")
    if args.missing:
        for row in rows:
            for place in row.must_cite:
                if place not in row.shown[args.missing]:
                    print(f"{row.case_id}\n    {place}  {row.text[place]}")
    if args.json:
        args.json.write_text(json.dumps([row.__dict__ for row in rows], indent=1))


if __name__ == "__main__":
    main()
