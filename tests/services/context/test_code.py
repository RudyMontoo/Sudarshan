"""CR-1 — reading a repo's code with the parser, and in the same way as the twin."""

from __future__ import annotations

import re
import time
import tomllib
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from sudarshan_context.budget import Budget, estimate_tokens
from sudarshan_context.code import Code, CodeReader
from sudarshan_context.engine import build_pack
from sudarshan_context.pack import Call, Installed, Scanned
from sudarshan_twin import call_sites_javascript, call_sites_python
from sudarshan_twin.call_sites import _SUFFIX_EXTRACTORS
from tree_sitter import Parser

from tests.services.context.test_context_pack import EVENT, pack, shown

ROOT = Path(__file__).parents[3]


def read(
    source: str, file: str = "a.py", root: str = "lxml", lines: set[int] | None = None
) -> Code:
    return CodeReader({root}, 10, time.monotonic).read(file, source, lines or set())


@pytest.mark.parametrize(
    ("source", "names"),
    [
        ("import lxml", {"lxml"}),
        ("import lxml.html as h", {"h"}),
        ("from lxml import html, etree as et", {"html", "et"}),
        ("from lxml.html import (\n    clean,  # (a)\n    b as c,\n)", {"clean", "c"}),
        ("import os, lxml", {"lxml"}),
        ("import lxml.html as h, os", {"h"}),
        ("import os; import lxml", {"lxml"}),
        ("import os\r\nimport lxml\r\nlxml.x()\r\n", {"lxml"}),
        ("from lxml import \\\n    html, \\\n    etree", {"html", "etree"}),
        ("\ufeffimport lxml", {"lxml"}),
        ("try:\n    import lxml\nexcept ImportError:\n    lxml = None", {"lxml"}),
        ("from lxml import *", set()),
        ("import lxml_extra", set()),
        ("from other import lxml", set()),
        ("from .lxml import html", set()),
        ('text = """\nimport lxml\n"""', set()),
        ("# import lxml", set()),
    ],
)
def test_cr1_finds_the_names_a_python_import_binds(
    source: str, names: set[str]
) -> None:
    assert read(source).names == names


@pytest.mark.parametrize(
    ("source", "names"),
    [
        ("const ws = require('ws');", {"ws"}),
        ("import WebSocket, { Server as S } from 'ws';", {"WebSocket", "S"}),
        ("import ws, { X } from 'ws'", {"ws", "X"}),
        ('import * as ws from "ws"', {"ws"}),
        ("const {\n  a,\n  b: c,\n} = require('ws/lib/x')", {"a", "c"}),
        ("const a = 1,\n  ws = require('ws'),\n  b = 2", {"ws"}),
        ("const S = require('ws').Server", {"S"}),
        ("const m = await import('ws')", {"m"}),
        ("import x from 'ws-other'", set()),
        ("import 'ws'", set()),
        ("export { a } from 'ws'", set()),
        ("foo(a, b)\nrequire('ws')", set()),
        ("// const ws = require('ws')", set()),
    ],
)
@pytest.mark.parametrize("file", ["a.js", "a.ts", "a.tsx"])
def test_cr1_finds_the_names_a_javascript_import_binds(
    source: str, names: set[str], file: str
) -> None:
    assert read(source, file, "ws").names == names


def test_cr1_finds_the_names_a_typescript_import_binds() -> None:
    assert read("import type { T } from 'ws'", "a.ts", "ws").names == {"T"}
    assert read("import x = require('ws')", "a.ts", "ws").names == {"x"}


@pytest.mark.parametrize(
    ("file", "source", "lines"),
    [
        ("a.py", "a = 1\nfrom ws import (\n  html,\n)", [2]),
        ("a.py", "from ws import *", [1]),
        ("a.js", "f()\nconst {\n  a\n} = require('ws')", [2]),
        ("a.js", "import {\n  a\n} from 'ws'\nimport 'ws/b'", [1, 4]),
        ("a.js", "\nexport * from 'ws'", [2]),
        ("a.js", "\n\nf(require('ws').a)", [3]),
    ],
)
def test_cr1_an_import_is_reported_on_its_first_line(
    file: str, source: str, lines: list[int]
) -> None:
    assert read(source, file, "ws").import_lines == lines


@pytest.mark.parametrize(
    ("file", "line", "names"),
    [
        ("a.py", "tree = html.parse(f)", {"tree"}),
        ("a.py", "self.tree = html.parse(f)", {"tree"}),
        ("a.py", "a, b = html.parse(f)", {"a", "b"}),
        ("a.py", "with html.open(f) as page: pass", {"page"}),
        ("a.py", "with open(f) as g, html.open(g) as page: pass", {"page"}),
        ("a.py", "if (n := html.parse(f)): pass", {"n"}),
        ("a.py", "a = html.parse(f)\nb = a.root()", {"a", "b"}),
        ("a.py", "x = tree == html.parse(f)", set()),
        ("a.py", "x = other(html)", set()),
        ("a.js", "const vm = new html(options);", {"vm"}),
        ("a.js", "const { a, b: c } = html.run();", {"a", "c"}),
        ("a.js", "class A { vm = new html(); }", {"vm"}),
        ("a.ts", "const vm: Type = await html(options);", {"vm"}),
        ("a.ts", "class A { private vm: html = new html(); }", {"vm"}),
    ],
)
def test_cr1_follows_an_object_made_from_the_package(
    file: str, line: str, names: set[str]
) -> None:
    start = "from lxml import html\n" if file == "a.py" else "import html from 'lxml'\n"
    assert set(read(start + line, file).made) == names


@pytest.mark.parametrize(
    ("file", "source", "line", "name"),
    [
        ("a.py", "def tidy(\n    x,\n) -> str:\n    h(x)", 4, "tidy"),
        ("a.py", "def tidy(x):\n    a = 1\n# note\n    h(x)", 4, "tidy"),
        ("a.py", 'def tidy(x):\n    a = """\nb\n"""\n    h(x)', 5, "tidy"),
        ("a.py", "class Page:\n    def __init__(self):\n        h()", 3, "Page"),
        ("a.py", "def a():\n    pass\nh(x)", 3, None),
        ("a.js", "class A {\n  run(x) {\n    h(x);\n  }\n}", 3, "run"),
        ("a.js", "class A {\n  constructor(x) {\n    h(x);\n  }\n}", 3, "A"),
        ("a.js", "function go(x)\n{\n  h(x);\n}", 3, "go"),
        ("a.js", "const go = async (x) => {\n  h(x);\n};", 2, "go"),
        ("a.js", "exports.go = function (x) {\n  h(x);\n};", 2, "go"),
        ("a.js", "const o = {\n  go: () => {\n    h(x);\n  }\n};", 3, "go"),
        ("a.js", "function go() {\n  f(() => {\n    h(x);\n  });\n}", 3, "go"),
        ("a.js", "if (x) {\n  h(x);\n}", 2, None),
        (
            "a.ts",
            "class A {\n  async run(\n    x: T,\n  ): P {\n    h();\n }}",
            5,
            "run",
        ),
    ],
)
def test_cr1_finds_the_function_around_a_call(
    file: str, source: str, line: int, name: str | None
) -> None:
    assert read(source, file, lines={line}).functions.get(line) == name


# ------------------------------------------------------------- hostile files (CR-1)


@pytest.mark.parametrize("unit", ["(", "[", "{", "a<", "f(", "`${", "def f(", "'"])
@pytest.mark.parametrize("file", ["a.py", "a.js", "a.ts", "a.tsx"])
def test_cr1_a_deeply_nested_file_neither_crashes_nor_hangs(
    file: str, unit: str
) -> None:
    source = "import lxml\n" if file == "a.py" else "import lxml from 'lxml'\n"
    source += unit * (200_000 // len(unit))
    started = time.monotonic()
    read(source, file, lines={2})
    assert time.monotonic() - started < 4


@settings(max_examples=150, deadline=None)
@given(
    st.text(alphabet="(){}[]'\"`$=.,;:\n ab\\<>/*#\ufeff\x00\ud800漏", max_size=300),
    st.sampled_from(["a.py", "a.js", "a.ts", "a.tsx"]),
)
def test_cr1_no_text_makes_the_reader_fail(text: str, file: str) -> None:
    code = read(f"import lxml from 'lxml'\n{text}", file, lines={1, 2, 3})
    assert all(re.fullmatch(r"[\w$]+", name) for name in code.names | set(code.made))
    assert all(line >= 1 for line in code.import_lines)


def test_cr1_a_file_with_a_syntax_error_is_read_and_marked() -> None:
    code = read("import lxml\ndef broken(:\n\nx = lxml.a()\n")
    assert "lxml" in code.names
    assert code.problem == "syntax errors"
    assert read("import lxml\n").problem == ""


def test_cr1_a_file_that_takes_too_long_gives_nothing_and_is_marked() -> None:
    source = "import lxml\n" + "a(b)\n" * 60_000
    ticks = iter(range(1_000_000))
    reader = CodeReader({"lxml"}, 10, lambda: next(ticks) * 1.5)
    assert reader.read("a.py", source, {2}) == Code(problem="out of time")
    late = CodeReader({"lxml"}, 0, time.monotonic)
    assert late.read("a.py", source, {2}) == Code(problem="out of time")


def test_cr1_the_parser_itself_is_stopped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sudarshan_context.code.MAX_FILE_SECONDS", 0.001)
    code = read("import lxml\n" + "a(b)\n" * 60_000)
    assert code == Code(problem="out of time")


def test_cr1_a_file_that_was_not_fully_read_is_named_in_the_facts() -> None:
    call = [Call("lxml.a", "a.py", 2)]
    broken = pack({"a.py": "import lxml\nlxml.a()\ndef x(:\n"}, call)
    large = pack({"a.py": "import lxml\nlxml.a()\n" + "a = 1\n" * 90_000}, call)
    clean = pack({"a.py": "import lxml\nlxml.a()\n"}, call)
    notes = [
        [fact.text for fact in result.facts if fact.kind == "not_read"]
        for result in (broken, large, clean)
    ]
    assert notes[0] == ["not fully read: a.py (syntax errors)"]
    assert notes[1] == ["not fully read: a.py (too large)"]
    assert notes[2] == []
    assert "a.py:2" in shown(broken) and "a.py:2" in shown(large)


def test_cr2_many_unread_files_do_not_fill_the_facts() -> None:
    files = {f"f{n}.py": "import lxml\ndef x(:\n" for n in range(300)}
    note = next(f for f in pack(files).facts if f.kind == "not_read")
    named = note.text.count("syntax errors")
    assert note.text.endswith(f"and {300 - named} more")
    assert estimate_tokens(note.text) <= 1_100


def test_cr1_the_time_for_reading_code_is_limited_for_the_whole_repo() -> None:
    files = {f"f{n}.py": "import lxml\n" + "a(b)\n" * 9_000 for n in range(90)}
    started = time.monotonic()
    result = build_pack(
        item_id="item-1",
        event=EVENT,
        advisory="",
        installed=[Installed("lxml", "1", "r.txt", True, "runtime")],
        calls=[Call("lxml.a", "f50.py", 1)],
        files=files,
        redact=Scanned,
        budget=Budget(parse_seconds=0.3),
    )
    assert time.monotonic() - started < 3
    assert "out of time" in next(f.text for f in result.facts if f.kind == "not_read")
    # The files with calls are read first, whatever they are called.
    assert "f50.py" not in next(f.text for f in result.facts if f.kind == "not_read")


# ------------------------------------------------------------ the same as the twin

PYTHON = """import lxml
import lxml.html
import lxml.html as h
import os, lxml.etree as e, sys
from lxml import a, b as c
from lxml.html import (d,
    f as g)
from lxml import *
from .lxml import nope
from other import lxml as nope2
import other as a
if x:
    from lxml import late
"""
JAVASCRIPT = """import x from 'lxml';
import * as star from 'lxml/deep';
import y, { a, b as c, default as d } from 'lxml';
import no from 'lxml-other';
const r = require('lxml'), { e, f: g } = require('lxml');
const m = require('lxml').member;
const p = (await import('lxml')).q;
const { h = 1, i: { j }, ...rest } = require('lxml');
const called = require('lxml')();
let copy = x;
import c from 'other';
export { z } from 'lxml';
"""
TYPESCRIPT = """import type { T } from 'lxml';
import q = require('lxml');
const s = require('lxml') as any;
const t = <any>require('lxml');
const u = require('lxml')!;
load<T>(q);
"""
SAMPLES = [
    ("a.py", PYTHON),
    ("a.py", "import lxml\ndef broken(:\nfrom lxml import x\n"),
    *[(f"a{suffix}", JAVASCRIPT) for suffix in _SUFFIX_EXTRACTORS if suffix != ".py"],
    *[(f"a{suffix}", TYPESCRIPT) for suffix in (".ts", ".mts", ".cts")],
    ("a.tsx", TYPESCRIPT.replace("<any>", "")),
    ("a.js", "import x from 'lxml'\nfunction ( {\nconst y = require('lxml')\n"),
]


def names_of_the_twin(file: str, source: str) -> set[str]:
    data = source.encode()
    if file.endswith(".py"):
        tree = call_sites_python._PARSER.parse(data)
        bound = call_sites_python._import_bindings(tree.root_node)
        return {n for n, path in bound.items() if path.split(".")[0] == "lxml"}
    parsers: dict[object, Parser] = {
        call_sites_javascript.extract: call_sites_javascript._PARSER,
        call_sites_javascript.extract_typescript: (
            call_sites_javascript._TYPESCRIPT_PARSER
        ),
        call_sites_javascript.extract_tsx: call_sites_javascript._TSX_PARSER,
    }
    parser = parsers[_SUFFIX_EXTRACTORS[Path(file).suffix]]
    found = call_sites_javascript._import_bindings(parser.parse(data).root_node)
    # For `{ i: { j } }` the twin stores the text `{ j }`, which no call can match.
    return {
        name
        for name, (package, _) in found.items()
        if package.split("/")[0] == "lxml" and re.fullmatch(r"[\w$]+", name)
    }


@pytest.mark.parametrize(("file", "source"), SAMPLES)
def test_dt5_cr1_both_parsers_find_the_same_names(file: str, source: str) -> None:
    names = names_of_the_twin(file, source)
    assert names
    assert read(source, file).names == names


def test_dt5_cr1_both_parsers_read_the_same_kinds_of_file() -> None:
    reader = CodeReader({"lxml"}, 10, time.monotonic)
    assert {s for s in _SUFFIX_EXTRACTORS if not reader.reads(f"a{s}")} == set()
    assert not reader.reads("a.vue")


def test_dt5_cr1_both_services_pin_the_same_parser() -> None:
    def pins(service: str) -> list[str]:
        text = (ROOT / "services" / service / "pyproject.toml").read_text("utf-8")
        needs = tomllib.loads(text)["project"]["dependencies"]
        return sorted(need for need in needs if need.startswith("tree-sitter"))

    assert len(pins("twin")) == 4
    assert pins("context") == pins("twin")


def test_cr1_the_option_that_crashes_the_process_is_not_used() -> None:
    # tree-sitter 0.25.0: any `progress_callback` ends in a segmentation fault.
    source = (ROOT / "services/context/src/sudarshan_context/code.py").read_text()
    assert "progress_callback=" not in source
