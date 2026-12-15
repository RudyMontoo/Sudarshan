"""DT-5 — call sites via tree-sitter, for both languages and the untrusted-input caps.

`extract_call_sites` needs no network and no external binary (tree-sitter is a pure
Python wheel), so every test here runs in the ordinary unit suite.
"""

from __future__ import annotations

from pathlib import Path

from sudarshan_twin.call_sites import (
    CallSiteRow,
    extract_call_sites,
)
from sudarshan_twin.call_sites_javascript import extract as extract_javascript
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
