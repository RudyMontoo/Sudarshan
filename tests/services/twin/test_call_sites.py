"""DT-5 — call sites via tree-sitter, for both languages and the untrusted-input caps.

`extract_call_sites` needs no network and no external binary (tree-sitter is a pure
Python wheel), so every test here runs in the ordinary unit suite.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from sudarshan_twin.call_sites import (
    CallSiteRow,
    extract_call_sites,
)
from sudarshan_twin.call_sites_javascript import extract as extract_javascript
from sudarshan_twin.call_sites_javascript import extract_tsx, extract_typescript
from sudarshan_twin.call_sites_python import extract as extract_python

FIXTURE_REPO = (
    Path(__file__).resolve().parents[2] / "fixtures" / "repos" / "aliased-imports"
)


def write(tmp_path: Path, name: str, content: str) -> Path:
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


# --------------------------------------------------------------------- Python, DT-5


def test_dt5_bare_import_module_attr_call() -> None:
    rows = extract_python(b"import yaml\nyaml.load(a)\n")
    assert rows == [("yaml", "yaml.load", 2)]


def test_dt5_aliased_import_is_resolved() -> None:
    """`import yaml as y; y.load(...)` → `yaml.load` (DT-5's own example)."""
    rows = extract_python(b"import yaml as y\ny.load(a)\n")
    assert rows == [("yaml", "yaml.load", 2)]


def test_dt5_from_import_is_resolved() -> None:
    rows = extract_python(b"from yaml import load\nload(a)\n")
    assert rows == [("yaml", "yaml.load", 2)]


def test_dt5_from_import_alias_is_resolved() -> None:
    rows = extract_python(b"from yaml import load as l\nl(a)\n")
    assert rows == [("yaml", "yaml.load", 2)]


def test_dt5_nested_module_import_as() -> None:
    rows = extract_python(b"import xml.etree.ElementTree as ET\nET.parse(f)\n")
    assert rows == [("xml", "xml.etree.ElementTree.parse", 2)]


def test_dt5_a_bare_dotted_import_is_not_rewritten_to_its_full_path() -> None:
    """`import a.b.c` binds only `a`, to itself — unlike an alias, which binds to the
    deepest target. See `call_sites_python.py`'s module docstring."""
    rows = extract_python(b"import a.b.c\na.foo(x)\n")
    assert rows == [("a", "a.foo", 2)]


def test_a_name_never_imported_is_not_reported() -> None:
    rows = extract_python(b"mystery.load(a)\n")
    assert rows == []


def test_a_file_tree_sitter_cannot_parse_cleanly_does_not_crash() -> None:
    """tree-sitter is error-recovering by design; broken syntax still parses into a
    tree, just one with fewer resolvable calls."""
    rows = extract_python(b"import yaml\nyaml.load(((((\n")
    assert isinstance(rows, list)


# ------------------------------------------------------------------- JavaScript, DT-5


def test_dt5_js_default_import_call() -> None:
    rows = extract_javascript(b'import yaml from "yaml";\nyaml.load(a);\n')
    assert rows == [("yaml", "yaml.load", 2)]


def test_dt5_js_namespace_import_call() -> None:
    rows = extract_javascript(b'import * as y from "yaml";\ny.load(a);\n')
    assert rows == [("yaml", "yaml.load", 2)]


def test_dt5_js_named_import_call() -> None:
    rows = extract_javascript(b'import { load } from "yaml";\nload(a);\n')
    assert rows == [("yaml", "yaml.load", 2)]


def test_dt5_js_named_import_alias_call() -> None:
    rows = extract_javascript(b'import { load as l } from "yaml";\nl(a);\n')
    assert rows == [("yaml", "yaml.load", 2)]


def test_dt5_js_commonjs_require_call() -> None:
    rows = extract_javascript(b'const yaml2 = require("yaml");\nyaml2.load(a);\n')
    assert rows == [("yaml", "yaml.load", 2)]


def test_dt5_js_commonjs_destructured_require_call() -> None:
    rows = extract_javascript(b'const { load } = require("yaml");\nload(a);\n')
    assert rows == [("yaml", "yaml.load", 2)]


def test_dt5_js_commonjs_destructured_require_alias_call() -> None:
    rows = extract_javascript(b'const { load: l2 } = require("yaml");\nl2(a);\n')
    assert rows == [("yaml", "yaml.load", 2)]


# A constructor call is a call site too: `new X(...)` is a `new_expression` in the
# grammar, not a `call_expression`.


def test_dt5_js_new_on_a_default_import() -> None:
    rows = extract_javascript(b'import WebSocket from "ws";\nnew WebSocket(url);\n')
    assert rows == [("ws", "ws", 2)]


def test_dt5_js_new_on_a_member_of_a_default_import() -> None:
    rows = extract_javascript(b'import ws from "ws";\nnew ws.Server({ port });\n')
    assert rows == [("ws", "ws.Server", 2)]


def test_dt5_js_new_on_a_named_import() -> None:
    rows = extract_javascript(b'import { NodeVM } from "vm2";\nnew NodeVM(o);\n')
    assert rows == [("vm2", "vm2.NodeVM", 2)]


def test_dt5_js_new_on_a_named_import_alias() -> None:
    rows = extract_javascript(b'import { NodeVM as V } from "vm2";\nnew V(o);\n')
    assert rows == [("vm2", "vm2.NodeVM", 2)]


def test_dt5_js_new_on_a_namespace_import() -> None:
    rows = extract_javascript(b'import * as ws from "ws";\nnew ws.Server(o);\n')
    assert rows == [("ws", "ws.Server", 2)]


def test_dt5_js_new_on_a_commonjs_require() -> None:
    rows = extract_javascript(
        b'const ws = require("ws");\nconst { NodeVM } = require("vm2");\n'
        b"new ws.Server(o);\nnew NodeVM(o);\n"
    )
    assert rows == [("ws", "ws.Server", 3), ("vm2", "vm2.NodeVM", 4)]


def test_dt5_js_new_without_parentheses() -> None:
    """`new X;` is a legal constructor call with no argument list."""
    rows = extract_javascript(b'import { NodeVM } from "vm2";\nnew NodeVM;\n')
    assert rows == [("vm2", "vm2.NodeVM", 2)]


def test_dt5_js_new_followed_by_a_method_call_is_one_call_site() -> None:
    """`new VM().run(x)` is a call wrapped around a `new`; only the `new` names an
    import, so it must yield one row, not two."""
    rows = extract_javascript(b'import { VM } from "vm2";\nnew VM().run(x);\n')
    assert rows == [("vm2", "vm2.VM", 2)]


def test_dt5_js_plain_and_new_calls_are_each_found_once() -> None:
    rows = extract_javascript(
        b'import * as m from "m";\nm.make(a);\nnew m.Thing(m.make(b));\n'
    )
    assert rows == [("m", "m.make", 2), ("m", "m.Thing", 3), ("m", "m.make", 3)]


def test_dt5_js_new_on_a_name_never_imported_is_not_reported() -> None:
    """The browser's own `WebSocket` is not the `ws` package."""
    rows = extract_javascript(b'import ws from "ws";\nnew WebSocket(url);\n')
    assert rows == []


@pytest.mark.parametrize(
    ("source", "symbol"),
    [
        # Memos draws its diagrams with exactly this shape.
        (b'const m = (await import("yaml")).default;\nm.load(a);', "yaml.load"),
        (b'const m = await import("yaml");\nm.load(a);', "yaml.load"),
        (b'const m = await import("yaml");\nm.default.load(a);', "yaml.load"),
        (b'const { load } = await import("yaml");\nload(a);', "yaml.load"),
        (b'const { load: l } = await import("yaml");\nl(a);', "yaml.load"),
        (b'const { default: y } = await import("yaml");\ny.load(a);', "yaml.load"),
        (b'const l = (await import("yaml")).load;\nl(a);', "yaml.load"),
        (b'\n(await import("yaml")).load(a);', "yaml.load"),
        (b'const { VM } = await import("yaml");\nnew VM();', "yaml.VM"),
    ],
)
def test_dt5_js_a_dynamic_import_is_resolved(source: bytes, symbol: str) -> None:
    body = b"async function f() {" + source + b"}\n"
    for extract in (extract_javascript, extract_typescript, extract_tsx):
        assert extract(body) == [("yaml", symbol, 2)]


@pytest.mark.parametrize(
    ("source", "symbol"),
    [
        (b'const l = require("yaml").load;\nl(a);', "yaml.load"),
        (b'\nrequire("yaml").load(a);', "yaml.load"),
        (b'\nrequire("yaml")(a);', "yaml"),
        (b'\nnew (require("yaml").VM)();', "yaml.VM"),
    ],
)
def test_dt5_js_a_require_used_in_place_is_resolved(source: bytes, symbol: str) -> None:
    assert extract_javascript(source) == [("yaml", symbol, 2)]


def test_dt5_js_the_default_member_is_the_module_itself() -> None:
    """`import x` and `import { default as x }` name the same thing."""
    rows = extract_javascript(
        b'import { default as y } from "yaml";\ny.load(a);\n'
        b'import * as z from "yaml";\nz.default.load(a);\n'
    )
    assert rows == [("yaml", "yaml.load", 2), ("yaml", "yaml.load", 4)]


@pytest.mark.parametrize(
    "source",
    [
        b'await import("yaml");',
        b"const m = await import(name); m.load(a);",
        b'const p = import("yaml"); p.then(a);',  # a promise, not the module
        b'import("yaml").then(a);',
    ],
)
def test_dt5_js_what_is_not_the_module_is_not_reported(source: bytes) -> None:
    assert extract_javascript(source) == []


def test_dt5_js_what_a_required_function_returned_is_not_the_module() -> None:
    rows = extract_javascript(b'const v = require("yaml")(a);\nv.load(a);\n')
    assert rows == [("yaml", "yaml", 1)]


def test_js_package_is_the_raw_module_string_not_split() -> None:
    """`package` is the module string exactly as written — `@babel/core` and
    `lodash/debounce` are never split (same "raw, no normalisation" choice as
    Python)."""
    rows = extract_javascript(
        b'import debounce from "lodash/debounce";\ndebounce(a);\n'
    )
    assert rows == [("lodash/debounce", "lodash/debounce", 2)]


def test_a_require_call_itself_is_not_reported() -> None:
    rows = extract_javascript(b'require("yaml");\n')
    assert rows == []


# ------------------------------------------------------------------- TypeScript, DT-5


def test_dt5_ts_calls_are_found_among_type_annotations() -> None:
    rows = extract_typescript(
        b'import { load } from "yaml";\n'
        b"interface Config { name: string }\n"
        b"enum Mode { A = 1 }\n"
        b"abstract class Loader<T> {\n"
        b"  constructor(private readonly text: string) {}\n"
        b"  read(): Config { return load(this.text) as Config; }\n"
        b"}\n"
        b"const c: Config = load(a)!;\n"
    )
    assert rows == [("yaml", "yaml.load", 6), ("yaml", "yaml.load", 8)]


def test_dt5_ts_a_call_with_type_arguments_is_found() -> None:
    """The JavaScript grammar reads `load<Config>(a)` as two comparisons and reports no
    error, which is why `.ts` needs its own grammar."""
    source = b'import { load } from "yaml";\nload<Config>(a);\n'
    assert extract_typescript(source) == [("yaml", "yaml.load", 2)]
    assert extract_javascript(source) == []


def test_dt5_ts_new_with_type_arguments_is_found() -> None:
    rows = extract_typescript(
        b'import { NodeVM } from "vm2";\nconst v: NodeVM = new NodeVM<T>(o);\n'
    )
    assert rows == [("vm2", "vm2.NodeVM", 2)]


def test_dt5_ts_import_equals_require_is_resolved() -> None:
    """TypeScript's own CommonJS import form."""
    rows = extract_typescript(b'import ws = require("ws");\nnew ws.Server(o);\n')
    assert rows == [("ws", "ws.Server", 2)]


@pytest.mark.parametrize(
    "call",
    [
        b"ws!.connect(a);",
        b"(ws as any).connect(a);",
        b"(ws satisfies W).connect(a);",
        b"(<any>ws).connect(a);",
        b"(ws as unknown as W).connect(a);",
    ],
)
def test_dt5_ts_a_type_assertion_around_the_module_does_not_hide_the_call(
    call: bytes,
) -> None:
    """These only change the static type; at run time the callee is still the import."""
    rows = extract_typescript(b'import ws from "ws";\n' + call + b"\n")
    assert rows == [("ws", "ws.connect", 2)]


def test_dt5_ts_a_type_assertion_around_require_is_resolved() -> None:
    rows = extract_typescript(b'const ws = require("ws") as W;\nnew ws.Server(o);\n')
    assert rows == [("ws", "ws.Server", 2)]


def test_dt5_ts_a_type_only_import_is_not_a_call_site() -> None:
    rows = extract_typescript(
        b'import type { Config } from "yaml";\nconst c: Config = make();\n'
    )
    assert rows == []


def test_dt5_tsx_calls_inside_jsx_are_found() -> None:
    rows = extract_tsx(
        b'import { load, Parser } from "yaml";\n'
        b"const view = (p: Props) => (\n"
        b"  <App config={load<Config>(p.text)}>\n"
        b"    {new Parser(p.text).name}\n"
        b"  </App>\n"
        b");\n"
    )
    assert rows == [("yaml", "yaml.load", 3), ("yaml", "yaml.Parser", 4)]


@pytest.mark.parametrize("suffix", [".ts", ".mts", ".cts", ".tsx"])
def test_dt5_ts_every_typescript_suffix_is_scanned(tmp_path: Path, suffix: str) -> None:
    write(tmp_path, f"app{suffix}", 'import { load } from "yaml";\nload<C>(a);\n')
    assert extract_call_sites(tmp_path) == [
        CallSiteRow(package="yaml", symbol="yaml.load", file=f"app{suffix}", line=2)
    ]


def test_dt5_ts_an_angle_bracket_assertion_parses_in_ts_files(tmp_path: Path) -> None:
    """`<T>x` is a type assertion in `.ts` but opens a JSX tag in `.tsx`, so the two
    suffixes cannot share one grammar."""
    write(tmp_path, "a.ts", 'import { load } from "yaml";\nconst c = <C>load(a);\n')
    assert [(r.symbol, r.line) for r in extract_call_sites(tmp_path)] == [
        ("yaml.load", 2)
    ]


# ------------------------------------------------------------- the walk and its caps


def test_call_sites_skip_vendor_and_node_modules_directories(tmp_path: Path) -> None:
    write(tmp_path, "app.py", "import yaml\nyaml.load(a)\n")
    write(tmp_path, "vendor/skip.py", "import yaml\nyaml.load(a)\n")
    write(tmp_path, "node_modules/yaml/index.js", 'require("x").load(a);\n')

    rows = extract_call_sites(tmp_path)

    assert [r.file for r in rows] == ["app.py"]


def test_call_site_scan_skips_a_file_over_the_byte_cap(tmp_path: Path) -> None:
    write(tmp_path, "small.py", "import yaml\nyaml.load(a)\n")
    write(tmp_path, "big.py", "import yaml\n" + "yaml.load(a)\n" * 100)

    rows = extract_call_sites(tmp_path, max_file_bytes=40)

    assert [r.file for r in rows] == ["small.py"]


def test_call_site_scan_stops_at_its_time_budget_and_returns_partial_results(
    tmp_path: Path,
) -> None:
    write(tmp_path, "a.py", "import yaml\nyaml.load(a)\n")
    write(tmp_path, "b.py", "import yaml\nyaml.load(a)\n")

    # The deadline is already past by the first check inside the loop, so the scan
    # must stop before reading either file.
    clock = iter([0.0, 100.0, 100.0, 100.0])

    rows = extract_call_sites(tmp_path, timeout_seconds=1.0, now=lambda: next(clock))

    assert rows == []


def test_the_scan_never_raises_for_a_file_it_cannot_read(tmp_path: Path) -> None:
    missing_symlink = tmp_path / "dangling.py"
    missing_symlink.symlink_to(tmp_path / "does-not-exist.py")

    rows = extract_call_sites(tmp_path)

    assert rows == []


# ------------------------------------------------------------------- DT-8, idempotency


def test_dt8_the_same_tree_scanned_twice_yields_the_same_rows(tmp_path: Path) -> None:
    write(tmp_path, "app.py", "import yaml\nyaml.load(a)\n")

    first = extract_call_sites(tmp_path)
    second = extract_call_sites(tmp_path)

    assert first == second


# ------------------------------------------------------- the fixture repo, end to end


def test_the_fixture_repo_produces_every_planned_call_site() -> None:
    """spec 02 §Done when: "`yaml.load` call sites are found at the right lines" —
    extended here to every DT-5 shape the fixture exercises, both languages."""
    rows = {
        (r.package, r.symbol, r.file, r.line) for r in extract_call_sites(FIXTURE_REPO)
    }

    assert ("yaml", "yaml.load", "app.py", 20) in rows
    assert ("yaml", "yaml.load", "app.py", 21) in rows
    assert ("xml", "xml.etree.ElementTree.parse", "app.py", 22) in rows
    assert ("yaml", "yaml.load", "app.py", 23) in rows
    assert ("yaml", "yaml.load", "app.py", 24) in rows
    assert ("xml", "xml.etree.ElementTree.parse", "app.py", 25) in rows

    assert ("yaml", "yaml.load", "index.js", 11) in rows
    assert ("yaml", "yaml.load", "index.js", 12) in rows
    assert ("yaml", "yaml.load", "index.js", 13) in rows
    assert ("yaml", "yaml.load", "index.js", 14) in rows
    assert ("yaml", "yaml.load", "index.js", 15) in rows
    assert ("yaml", "yaml.load", "index.js", 16) in rows

    # vendor/ and node_modules/ are excluded, not merely unreported.
    files = {file for _, _, file, _ in rows}
    assert all("vendor" not in file and "node_modules" not in file for file in files)


def test_call_site_row_is_what_the_rest_of_the_module_expects() -> None:
    row = CallSiteRow(package="yaml", symbol="yaml.load", file="app.py", line=9)
    assert row.package == "yaml"
