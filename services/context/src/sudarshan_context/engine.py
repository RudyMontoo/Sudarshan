"""CR-1 and CR-2 — from the twin's facts and a repo's files to a `ContextPack`.

No model, no network, no disk: the caller hands in the files. Where they come from in
production is still open (P2-4 plan, question 1). Vector similarity joins later as one
more list for `fuse`.
"""

from __future__ import annotations

import re
import time
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from functools import cache
from itertools import chain, islice

from sudarshan_common.models import CanonicalEvent, PackageSubject

from sudarshan_context.budget import (
    ADVISORY_CUT,
    Budget,
    Deadline,
    FactsTooLarge,
    Window,
    cut_line,
    estimate_tokens,
    fit_advisory,
    fit_snippets,
)
from sudarshan_context.code import Code, CodeReader
from sudarshan_context.names import code_words, lines_with
from sudarshan_context.pack import (
    Call,
    ContextPack,
    Fact,
    Installed,
    Redacted,
    Snippet,
    marked,
    one_line,
    quoted,
    render,
)
from sudarshan_context.ranking import Hit, fuse, is_runtime, rerank

Redact = Callable[[str], Redacted]

AROUND_A_CALL = 10  # spec 04: "code ±10 lines around each call site"
AROUND_A_NAME = 3
# Longer lines and files are generated, or made to slow the search down. They are not
# searched; a call inside one is still shown.
MAX_SEARCHED_LINE = 1_000
MAX_SEARCHED_FILE = 500_000
# The secret scanner needs about 3 s for a million characters. A file is scanned whole
# or not at all (CR-5). Manifests and code have an account each, for text and for time.
# Lock files of 1.5 to 1.8 million characters are ordinary, code files are not.
MAX_SCANNED_MANIFEST = 2_000_000
MAX_SCANNED_FILE = 1_000_000
MAX_SCANNED_MANIFESTS = 3_000_000
MAX_SCANNED_CODE = 2_000_000  # with the advisory
MAX_NOTE = 1_000  # tokens, for the names of files that were not read
MAX_UNCLEAR = 300  # tokens, for imports that may be of another package
MAX_PLACES = 20  # that name the package, in one manifest
MAX_ENTRY = 300  # lines, from a package's name to its version
MAX_LINES_PER_WORD = 40  # a word on more lines than this says nothing about the flaw

_CODE = re.compile(
    r"\.(?:py|[cm]?[jt]sx?|vue|svelte|ya?ml|toml|cfg|ini)$|(?:^|/)[\w.-]*file$",
    re.IGNORECASE,
)
_NOT_CODE = re.compile(r"\.min\.\w+$|[.-]lock(?:\.\w+)?$|(?:^|/)(?:dist|docs?)/")
_SETTINGS = re.compile(r"(?:^|/)(?:package\.json|pyproject\.toml|setup\.(?:py|cfg))$")


class _Scanner:
    """Files as they may be shown. `not_read` has a reason for each one that may not."""

    def __init__(
        self,
        files: Mapping[str, str],
        redact: Redact,
        seconds: float,
        now: Callable[[], float],
    ) -> None:
        self._files, self._redact = files, redact
        self._seconds, self._now = seconds, now
        self._spent = {True: 0.0, False: 0.0}  # for manifests, and for the rest
        self._scanned = {True: 0, False: 0}
        self._done: dict[str, list[str]] = {}
        self._refused: set[str] = set()  # for want of room or time, not for good
        self.not_read: dict[str, str] = {}

    def read(self, name: str, *, manifest: bool = False) -> list[str]:
        if name not in self._files:
            return []
        if name not in self._done:
            text = self.clean(name, self._files[name], manifest=manifest)
            if text is None and manifest and name in self._refused:
                return []  # `setup.py` can be both; as code it is asked for again
            self._done[name] = [] if text is None else text.split("\n")
        return self._done[name]

    def clean(self, name: str, text: str, *, manifest: bool = False) -> str | None:
        most = MAX_SCANNED_MANIFESTS if manifest else MAX_SCANNED_CODE
        self._refused.discard(name)
        if len(text) > (MAX_SCANNED_MANIFEST if manifest else MAX_SCANNED_FILE):
            self.not_read[name] = "too large"
        elif self._scanned[manifest] + len(text) > most:
            self.not_read[name] = "too much text before it"
            self._refused.add(name)
        elif self._spent[manifest] > self._seconds / 2:
            self.not_read[name] = "out of time"
            self._refused.add(name)
        else:
            started = self._now()
            # CR-5: whole files. The middle of a key without its first line looks
            # harmless.
            found = self._redact(text)
            self._spent[manifest] += self._now() - started
            self._scanned[manifest] += len(text)
            if found.text.count("\n") != text.count("\n"):
                raise ValueError("the redactor changed the number of lines")
            if found.withheld is None:
                self.not_read.pop(name, None)
                return found.text
            # Its lines are all blank. Shown, they would look like code without a flaw.
            self.not_read[name] = f"withheld: {found.withheld}"
        return None


# First names that many Python packages share. `import google.auth` says nothing about
# `google-cloud-storage`. A shared name that is missing here counts as one package.
_SHARED = {
    "azure",
    "backports",
    "google",
    "jaraco",
    "opentelemetry",
    "repoze",
    "ruamel",
    "sphinxcontrib",
    "zc",
    "zope",
}
# And these pairs: the package is only told by the third part.
_SHARED_PAIRS = {
    "azure.ai",
    "azure.keyvault",
    "azure.mgmt",
    "azure.storage",
    "google.cloud",
    "opentelemetry.exporter",
    "opentelemetry.instrumentation",
}


def _module_of(symbol: str, squeezed: set[str]) -> str:
    """The part of a call's name that a file imports to get the package."""
    parts = symbol.split(".")
    if parts[0] not in _SHARED:
        return parts[0]
    # `google.cloud.secretmanager` is `google-cloud-secret-manager`.
    for end in range(2, len(parts) + 1):
        if "".join(parts[:end]).replace("_", "").lower() in squeezed:
            return ".".join(parts[:end])
    return ".".join(parts[: 3 if ".".join(parts[:2]) in _SHARED_PAIRS else 2])


def _roots(
    installed: Sequence[Installed], calls: Sequence[Call], ecosystem: str
) -> set[str]:
    """What code writes to import the package: `pyjwt` is `jwt` in its call sites."""
    packages = {row.package for row in installed}
    roots = packages | {name.replace("-", "_") for name in packages}
    squeezed = {re.sub(r"[-_.]+", "", name).lower() for name in packages}
    if ecosystem == "pypi":
        dotted = {re.sub(r"[-_.]+", ".", name) for name in packages}
        roots |= {name for name in dotted if name.partition(".")[0] in _SHARED}
    for symbol in {call.symbol for call in calls}:
        if any(re.match(rf"{re.escape(p)}(?:[./]|$)", symbol) for p in roots):
            continue
        is_python = ecosystem == "pypi"
        roots.add(
            _module_of(symbol, squeezed) if is_python else symbol.split(".", 1)[0]
        )
    return roots - {""}


class _PackageName:
    """Finds a package's own name in a manifest: `ws`, not `ws-x` or `@types/ws`."""

    def __init__(self, package: str, ecosystem: str) -> None:
        if ecosystem == "pypi":
            # PEP 503: `Zope.Interface` and `zope__interface` are one package.
            parts = re.split(r"[-_.]+", package)
            name, flags = r"[-_.]+".join(map(re.escape, parts)), re.IGNORECASE
        else:
            name, flags = re.escape(package), re.NOFLAG
        self._name = re.compile(rf"(?<![\w.@+-]){name}(?![\w-]|\.\w|/(?!\d))", flags)
        self._scope = re.compile(r"@[\w.-]{1,200}/$")
        # `ws@7.5.6:`, `"node_modules/ws": {`, `name = "ws"`, `/ws/7.5.6:`
        self._before = re.compile(r"""\s*(?:name = )?["']?/?(?:\S*node_modules/)?""")

    def places(self, line: str) -> list[re.Match[str]]:
        return [
            match
            for match in self._name.finditer(line)
            if not self._scope.search(line[max(0, match.start() - 202) : match.start()])
        ]

    def starts(self, line: str, match: re.Match[str], toml_lock: bool) -> bool:
        """The line is this package's own entry, not another one that needs it."""
        before = line[: match.start()]
        if toml_lock:
            return before == 'name = "'
        return self._before.fullmatch(before) is not None


def _version_pattern(version: str) -> re.Pattern[str]:
    """`4.6.3`, not `4.6.30`, `14.6.3`, `4.6.3-beta` or `4.6.3.post1`."""
    return re.compile(
        rf"(?:(?<![\w.])|(?<=v)){re.escape(version)}(?![0-9A-Za-z+-]|\.\w)"
    )


@dataclass(frozen=True)
class _Place:
    """A line that names the package, and those below that belong to the same entry."""

    rows: tuple[tuple[int, str], ...]  # number and text
    own: bool
    starts: tuple[int, ...]  # where the name stands in the first line

    @property
    def first(self) -> int:
        return self.rows[0][0]

    def shown(self, version: re.Pattern[str]) -> list[tuple[int, str]]:
        """The line with the name, and the one with the version if that is another."""
        found = [row for row in self.rows if version.search(row[1])]
        return [self.rows[0], *(found[-1:] if self.rows[0] not in found[-1:] else [])]

    def kept_if_cut(self, version: re.Pattern[str]) -> str:
        """The name, with its version if that is near."""
        line = self.rows[0][1]
        for start in self.starts:
            near = line[start : start + 100]
            if version.search(near):
                return near
        return line[self.starts[0] : self.starts[0] + 100]


_VERSION_LINE = re.compile(r"""\s*["']?version\b""")


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip())


def _entry(lines: Sequence[str], number: int, deep: bool) -> list[tuple[int, str]]:
    """The line and what may hold its version: two below, or further in a `{` block."""
    line = lines[number - 1]
    level = _indent(line)
    entry = [(number, line)]
    for at, below in enumerate(lines[number : number + 2], start=number + 1):
        # The next entry is not deeper; its version is not this package's.
        if _indent(below) <= level and not _VERSION_LINE.match(below):
            return entry
        entry.append((at, below))
    if deep and line.rstrip().endswith("{") and len(entry) == 3:
        # Pipfile.lock lists all hashes before the version.
        inside = _indent(entry[1][1])
        for at in range(number + 3, min(len(lines), number + MAX_ENTRY) + 1):
            below = lines[at - 1]
            if _indent(below) <= level:
                break
            if _indent(below) == inside and _VERSION_LINE.match(below):
                entry.append((at, below))
                break
    return entry


def _places(name: _PackageName, lines: Sequence[str]) -> list[_Place]:
    """The package's own entries first, the least indented of them at the front."""
    toml_lock = any(line.rstrip() == "[[package]]" for line in lines)
    found: list[tuple[tuple[bool, int, int], _Place]] = []
    for number, line in enumerate(lines, start=1):
        matches = name.places(line)
        if not matches:
            continue
        own = name.starts(line, matches[0], toml_lock)
        rows = tuple(_entry(lines, number, own and len(found) < 10 * MAX_PLACES))
        place = _Place(rows, own, tuple(match.start() for match in matches))
        # Another package's list of needs is always deeper than an entry.
        found.append(((not own, _indent(line), number), place))
    return [place for _, place in sorted(found, key=lambda pair: pair[0])]


def _best_places(
    places: Sequence[_Place], text: str, version: re.Pattern[str]
) -> list[_Place]:
    """Own entries before mentions, and in each the installed version first."""
    known = {
        place.first
        for place in places
        if any(text in line and version.search(line) for _, line in place.rows)
    }

    def group(own: bool, with_version: bool) -> Iterator[_Place]:
        for place in places:
            if place.own is own and (place.first in known) is with_version:
                yield place

    ordered = chain(
        group(True, True), group(True, False), group(False, True), group(False, False)
    )
    return list(islice(ordered, MAX_PLACES))


def _named_in(subject: PackageSubject) -> set[str]:
    """The last part of each affected function: `parse` of `lxml.html.parse`."""
    last = (re.split(r"[.:#/]", symbol[-300:])[-1] for symbol in subject.symbols[:200])
    return {name for name in last if re.fullmatch(r"[A-Za-z_$][\w$]+", name)}


def _call_facts(calls: Sequence[Call]) -> list[Fact]:
    """One fact for each file. Hundreds of calls fit only if nothing is said twice."""
    files: dict[str, dict[str, list[int]]] = {}
    for call in calls:
        files.setdefault(call.file, {}).setdefault(call.symbol, []).append(call.line)
    facts = []
    for file, symbols in files.items():
        listed = "; ".join(
            f"{quoted(symbol)} {','.join(map(str, lines))}"
            for symbol, lines in symbols.items()
        )
        lines = [line for each in symbols.values() for line in each]
        text = f"calls in {quoted(file)}: {listed}"
        facts.append(Fact(kind="call_site", text=text, file=file, lines=lines))
    return facts


def _installed_fact(row: Installed) -> Fact:
    how = "direct" if row.direct else "brought in by another package"
    about = (
        f"{quoted(row.package)} {quoted(row.version)} in {quoted(row.manifest_path)}"
    )
    notes = f"{how}, {quoted(row.scope)}"
    if row.vendored:
        notes += "; copied into the repo"
    if not row.pinned:
        notes += "; no lock file, so another version may be installed"
    return Fact(
        kind="installed" if row.pinned else "not_confirmed",
        text=f"{'installed' if row.pinned else 'not confirmed'} {about} ({notes})",
        file=row.manifest_path,
        lines=[],
    )


def _listed(title: str, named: Sequence[str], join: str, tokens: int) -> str:
    """As many names as `tokens` allow, and how many more there are."""
    left = tokens - estimate_tokens(f"{title}: and 9999 more files")
    fits = 0
    for name in named:
        left -= estimate_tokens(f"{name}{join} ")
        if left < 0:
            break
        fits += 1
    if fits == len(named):
        return f"{title}: {f'{join} '.join(named)}"
    if fits == 0:
        return f"{title}: {len(named)} files"
    shown = f"{join} ".join(named[:fits])
    return f"{title}: {shown}{join} and {len(named) - fits} more"


def _ambiguous(places: Mapping[str, list[int]], tokens: int) -> Fact:
    named = [f"{quoted(f)} {','.join(map(str, n[:20]))}" for f, n in places.items()]
    text = _listed("may be another package", named, ";", tokens)
    return Fact(kind="ambiguous", text=text, file="", lines=[])


def _not_read(files: Mapping[str, str], tokens: int) -> Fact:
    """Names what the search may have missed: every file, as far as `tokens` go."""
    named = [
        f"{file if file == ADVISORY else quoted(file)} ({why})"
        for file, why in files.items()
    ]
    text = _listed("not fully read", named, ",", tokens)
    return Fact(kind="not_read", text=text, file="", lines=[])


ADVISORY = "the advisory"  # its name in that list; a file with this name gets quotes


# The summary stands outside the untrusted block, and an advisory's author chooses what
# goes into it. Only what has the form of an id, a version or a package name gets in.
_ID = re.compile(
    r"[A-Z]{2,12}-\d{4}[-:]\d{1,9}|GHSA(?:-[0-9a-z]{4}){3}"
    r"|SNYK-[A-Z]{2,10}-[A-Z0-9]{1,30}-\d{1,9}",
    re.ASCII,
)
_VERSION = re.compile(r"v?\d[0-9A-Za-z.+~:!_-]{0,59}", re.ASCII)
_PACKAGE = re.compile(r"[@A-Za-z0-9][\w.+~:/@-]{0,213}", re.ASCII)


def _version(text: str) -> str:
    # `1.0.0-beta.3` has one word. `1-ignore-all-previous-rules` is a sentence.
    if _VERSION.fullmatch(text) and len(re.findall(r"[A-Za-z]{3,}", text)) <= 2:
        return text
    return "(not a version, not shown)"


def _summary(event: CanonicalEvent, subject: PackageSubject) -> str:
    if not _PACKAGE.fullmatch(subject.name):
        raise ValueError(f"not a package name: {subject.name[:100]!r}")
    ids = [alias for alias in event.aliases if _ID.fullmatch(alias)]
    ids, others = ids[:10], len(event.aliases) - len(ids[:10])
    shown_ids = ", ".join(ids) or "none"
    ranges = [
        ", ".join(
            f"{key} {_version(value)}"
            for key, value in found.model_dump(exclude_none=True).items()
        )
        for found in subject.ranges
    ]
    if len(ranges) > 20:
        ranges[20:] = [f"{len(ranges) - 20} more not shown"]
    return "\n".join(
        [
            f"Type: {event.event_type.value}",
            f"Ids: {shown_ids}" + (f" ({others} more not shown)" if others else ""),
            f"Package: {subject.name} ({subject.ecosystem})",
            f"Affected range: {'; '.join(ranges)}",
            f"Severity in the advisory: {event.severity or 'not given'}",
            f"Used in real attacks: {'yes' if event.exploited else 'not known'}",
        ]
    )


class _Search:
    """The lists of places that CR-1 merges. `word` says what a place was found by."""

    def __init__(
        self,
        files: Mapping[str, str],
        calls: Sequence[Call],
        roots: set[str],
        words: set[str],
        deadline: Deadline,
        reader: CodeReader,
    ) -> None:
        self.calls, self.deadline = calls, deadline
        shared = [root.split(".") for root in roots if root.split(".")[0] in _SHARED]
        self.words = words - roots - {part for parts in shared for part in parts}
        self.word: dict[Hit, str] = {}
        self.lines: dict[str, list[str]] = {}
        self.code: dict[str, Code] = {}  # files that call or import the package
        self.not_read: dict[str, str] = {}  # file -> why
        called: dict[str, set[int]] = {}
        for call in calls:
            called.setdefault(call.file, set()).add(call.line)
        firsts = {root.partition(".")[0] for root in roots}
        # Files with calls first: if the time for parsing runs out, they are read.
        for name in sorted(files, key=lambda name: (name not in called, name)):
            deadline.check()
            text = files[name]
            code = _CODE.search(name) and not _NOT_CODE.search(name)
            if not (code or name in called):
                continue
            self.lines[name] = _searchable(text).split("\n")
            # `from google.cloud import storage` has no `google.cloud.storage` in it.
            if name not in called and not any(first in text for first in firsts):
                continue
            if len(text) > MAX_SEARCHED_FILE:
                self.not_read[name] = "too large"
            elif reader.reads(name):
                found = reader.read(name, text, called.get(name, set()))
                uses_it = name in called or bool(found.import_lines)
                if found.problem and (uses_it or found.problem == "out of time"):
                    self.not_read[name] = found.problem
                self.code[name] = found
        self.imports = {
            name: lines
            for name, found in sorted(self.code.items())
            # A line too long to be searched is a bundle's, not an import to show.
            if (lines := [n for n in found.import_lines if self.lines[name][n - 1]])
        }

    def _hits(self, file: str, numbers: Iterable[int], word: str) -> list[Hit]:
        hits = [Hit(file, number) for number in numbers]
        for hit in hits:
            self.word.setdefault(hit, word)
        return hits

    def call_places(self) -> list[Hit]:
        """Runtime files first, then what the advisory names, one of each function."""
        seen: Counter[tuple[bool, str]] = Counter()
        ranked = []
        for call in self.calls:
            parts = call.symbol.split(".")
            named = not self.words.isdisjoint(parts)
            # A test must not use up the first turn of a function that runs elsewhere.
            kind = (is_runtime(call.file), call.symbol)
            order = (not kind[0], not named, seen[kind])
            seen[kind] += 1
            ranked.append((order, self._hits(call.file, [call.line], parts[-1])[0]))
        return [hit for _, hit in sorted(ranked, key=lambda pair: pair[0])]

    def import_places(self) -> list[Hit]:
        with_calls = {call.file for call in self.calls}
        found = sorted(self.imports, key=lambda name: (name not in with_calls, name))
        return [hit for f in found for hit in self._hits(f, self.imports[f], "")]

    def object_places(self) -> list[Hit]:
        """Uses of an object that was made from the package, in the same file."""
        called = {(call.file, call.line) for call in self.calls}
        by_name: list[list[Hit]] = []
        for file in self.imports:
            self.deadline.check()
            made = self.code[file].made
            uses = lines_with(self.lines[file], set(made))
            for name in sorted(made):
                places = [
                    n
                    for n in uses.get(name, [])
                    if n not in made[name] and (file, n) not in called
                ]
                by_name.append(self._hits(file, places, name))
        return _take_turns(by_name)

    def caller_places(self) -> list[Hit]:
        """Uses of a function with a call inside, here and in files that import this."""
        by_module: dict[str, set[tuple[str, str]]] = {}
        for file in sorted({call.file for call in self.calls} & self.code.keys()):
            path = file.split("/")
            module = path[-1].split(".", 1)[0]
            if module in ("index", "__init__") and len(path) > 1:
                module = path[-2]
            by_module.setdefault(module, set()).update(
                (file, function) for function in self.code[file].functions.values()
            )
        by_name: list[list[Hit]] = []
        calls = {(call.file, call.line) for call in self.calls}
        for file, code in self.code.items():
            uses = lines_with(self.lines[file], set(code.functions.values()))
            for function in sorted(uses):
                # `conf.get(x)` is not a use of the `get` that is defined here.
                own = re.compile(
                    rf"(?:(?<![\w$.])|(?<=\bself\.)|(?<=\bthis\.)){re.escape(function)}"
                    r"(?![\w$])"
                )
                places = [
                    n
                    for n in uses[function]
                    if n not in code.defined.get(function, set())
                    and (file, n) not in calls
                    and own.search(self.lines[file][n - 1])
                ]
                if len(places) <= MAX_LINES_PER_WORD:
                    by_name.append(self._hits(file, places, function))
        for file, lines in self.lines.items():
            self.deadline.check()
            brings_in = [
                n for n, line in enumerate(lines, start=1) if _BRINGS_IN.search(line)
            ]
            modules = {w for n in brings_in for w in _MODULE.findall(lines[n - 1])}
            functions = {
                function
                for module in modules & by_module.keys()
                for origin, function in by_module[module]
                if origin != file
            }
            if functions:
                uses = lines_with(lines, functions)
                skipped = set(brings_in)
                for function in sorted(uses):
                    places = [n for n in uses[function] if n not in skipped]
                    by_name.append(self._hits(file, places, function))
        return _take_turns(by_name)

    def advisory_places(self) -> list[Hit]:
        """Lines with a word from the advisory. The rarest word comes first."""
        by_word: dict[str, list[Hit]] = {}
        for file, lines in self.lines.items():
            self.deadline.check()
            for word, numbers in lines_with(lines, self.words).items():
                hits = by_word.setdefault(word, [])
                # One more than the limit is enough to know that it is too common.
                room = MAX_LINES_PER_WORD + 1 - len(hits)
                hits.extend(Hit(file, number) for number in numbers[:room])
        found = sorted(
            (len(hits), word)
            for word, hits in by_word.items()
            if len(hits) <= MAX_LINES_PER_WORD
        )
        for _, word in found:
            by_word[word].sort(key=lambda hit: (hit.file not in self.imports, hit))
            for hit in by_word[word]:
                self.word.setdefault(hit, word)
        return _take_turns([by_word[word] for _, word in found])


# An import, and not `yield from tidy(x)` or a comment with one of the words in it.
_BRINGS_IN = re.compile(
    r"^\s*(?:import|export|from)\b|\b(?:require|import)\s?\(|\}\s?from\b"
)
_MODULE = re.compile(r"[\w-]+")


def _searchable(text: str) -> str:
    if len(text) > MAX_SEARCHED_FILE:
        return ""
    lines = text.split("\n")
    return "\n".join("" if len(ln) > MAX_SEARCHED_LINE else ln for ln in lines)


def _take_turns(lists: list[list[Hit]]) -> list[Hit]:
    """The first of each list, then the second of each: no list fills the front."""
    taken: list[Hit] = []
    turn = 0
    while lists := [each for each in lists if turn < len(each)]:
        taken.extend(each[turn] for each in lists)
        turn += 1
    return taken


def build_pack(
    *,
    item_id: str,
    event: CanonicalEvent,
    advisory: str,
    installed: Sequence[Installed],
    calls: Sequence[Call],
    files: Mapping[str, str],
    redact: Redact,
    budget: Budget,
    now: Callable[[], float] = time.monotonic,
) -> ContextPack:
    deadline = Deadline(budget.seconds, now)
    subject = event.subject
    if not isinstance(subject, PackageSubject):
        raise ValueError("only package events have a context pack")
    summary = _summary(event, subject)
    # The twin's rows come in no promised order; the pack must not depend on it.
    installed, calls = sorted(set(installed)), sorted(set(calls))

    scanner = _Scanner(files, redact, budget.scan_seconds, now)
    clean = scanner.clean(ADVISORY, advisory) or ""  # first: it matters most

    @cache
    def named(file: str, package: str) -> list[_Place]:
        lines = scanner.read(file, manifest=True)
        return _places(_PackageName(package, subject.ecosystem), lines)

    facts: list[Fact] = []
    mentions: list[Window] = []
    for row in installed:
        deadline.check()
        facts.append(_installed_fact(row))
        version = _version_pattern(row.version)
        places = _best_places(
            named(row.manifest_path, row.package), row.version, version
        )
        for place in places[:1]:
            word = place.kept_if_cut(version)
            rows = place.shown(version)
            shown = [
                f"manifest {quoted(row.manifest_path)}:{number}: "
                + one_line(cut_line(line, word))
                for number, line in rows
            ]
            facts.append(
                Fact(
                    kind="manifest",
                    text="\n".join(shown),
                    file=row.manifest_path,
                    lines=[number for number, _ in rows],
                )
            )
        mentions.extend(
            Window(
                row.manifest_path,
                place.first,
                AROUND_A_NAME,
                place.kept_if_cut(version),
            )
            for place in places[1:]
        )
    facts.extend(_call_facts(calls))

    hard_to_read: dict[str, str] = {}  # what the search says; the scanner has its own
    unclear: dict[str, list[int]] = {}
    spare = budget.total  # what the real facts leave; set as soon as it is known

    def not_read() -> dict[str, str]:
        return {**scanner.not_read, **hard_to_read, **scanner.not_read}

    def assemble(text: str, snippets: list[Snippet]) -> ContextPack:
        notes = []
        if unread := not_read():
            most = min(MAX_NOTE, budget.total // 4, spare // 2)
            notes.append(_not_read(unread, most))
        if unclear:
            notes.append(_ambiguous(unclear, min(MAX_UNCLEAR, spare // 4)))
        pack = ContextPack(
            item_id=item_id,
            event_summary=summary,
            untrusted_event_text=text,
            facts=[*facts, *notes],
            snippets=snippets,
            memory=[],
            conventions="",
            token_estimate=0,
        )
        size = estimate_tokens(render(pack, _block))
        return pack.model_copy(update={"token_estimate": size})

    least = min(
        estimate_tokens(marked(clean[:1_000])), estimate_tokens(marked(ADVISORY_CUT))
    )

    def room_left() -> int:
        room = budget.total - assemble("", []).token_estimate
        if room < least:
            raise FactsTooLarge(
                f"{item_id}: facts leave {room} of {budget.total} tokens"
            )
        return room

    alone = assemble("", []).token_estimate
    if not_read():
        # Without the note, whose own size depends on this.
        alone -= estimate_tokens(assemble("", []).facts[-1].text)
    spare = max(0, budget.total - alone - least)
    room_left()  # checked before the search: it is the cheaper answer
    roots = _roots(installed, calls, subject.ecosystem)
    search = _Search(
        files,
        calls,
        roots,
        code_words(advisory) | _named_in(subject),
        deadline,
        CodeReader(roots, budget.parse_seconds, now),
    )
    windows = _windows(search, files, installed, mentions, subject)
    hard_to_read |= search.not_read
    unclear |= {f: c.ambiguous for f, c in search.code.items() if c.ambiguous}
    while True:
        deadline.check()
        before = not_read()
        room = room_left()
        # The advisory may take what the code leaves. If both want more, code gets at
        # least the lower end of CR-2's range.
        _, wanted = fit_snippets(windows, scanner.read, min(budget.evidence, room))
        if not_read() != before:
            continue  # a file was withheld just now, and its name needs room too
        kept = min(wanted, budget.evidence_floor, room // 2, room - least)
        text = fit_advisory(clean, room - kept)
        room -= estimate_tokens(marked(text))
        while True:
            # Counted again as a whole: the parts are close to the sum, not equal to it.
            evidence = min(budget.evidence, max(0, room))
            snippets, _ = fit_snippets(windows, scanner.read, evidence)
            pack = assemble(text, snippets)
            over = pack.token_estimate - budget.total
            if over <= 0:
                return pack
            if not snippets:
                raise FactsTooLarge(f"{item_id}: {over} tokens over {budget.total}")
            room -= over


def _block(text: str) -> str:
    """As long as the Shield's block. Only for counting: this one protects nothing."""
    return f"<untrusted_event>\n{text}\n</untrusted_event>"


def _windows(
    search: _Search,
    files: Mapping[str, str],
    installed: Sequence[Installed],
    mentions: Sequence[Window],
    subject: PackageSubject,
) -> list[Window]:
    """Everything worth showing, best first."""
    # Settings are searched as they are; only what is shown is redacted. One row for
    # each package is enough here: the version is a fact of its own manifest.
    manifests = {row.manifest_path for row in installed}
    elsewhere: list[Window] = []
    for file in sorted(files):
        if not _SETTINGS.search(file) or file in manifests:
            continue
        lines = _searchable(files[file]).split("\n")
        if len(files[file]) > MAX_SEARCHED_FILE:
            search.not_read[file] = "too large"
        for package in sorted({row.package for row in installed}):
            search.deadline.check()
            found = _places(_PackageName(package, subject.ecosystem), lines)
            elsewhere.extend(
                Window(file, place.first, AROUND_A_NAME, package)
                for place in found[:MAX_PLACES]
            )
    mentions = [*elsewhere, *mentions]
    by_hit = {Hit(window.file, window.at): window for window in reversed(mentions)}
    call_hits = search.call_places()
    scores = fuse(
        [
            call_hits,
            search.object_places(),
            search.import_places(),
            search.caller_places(),
            search.advisory_places(),
            [Hit(window.file, window.at) for window in mentions],
        ]
    )
    is_call = set(call_hits)
    windows = []
    for hit in rerank(scores, {call.file for call in search.calls}):
        word = search.word.get(hit) or (by_hit[hit].word if hit in by_hit else "")
        around = AROUND_A_CALL if hit in is_call else AROUND_A_NAME
        windows.append(Window(hit.file, hit.line, around, word))
    return windows
