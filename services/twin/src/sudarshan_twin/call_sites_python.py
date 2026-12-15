"""DT-5 — Python call sites via tree-sitter.

Two passes over one parse, both scoped to a single file ("resolved within the file",
DT-5): the first walk builds an alias table from every `import`/`from … import`
statement, the second walks every `call` node and resolves its callee against that
table. A base name the file never imported is not ours to report and is skipped, not
guessed.

The one subtlety that is not obvious from DT-5's one-line example (`yaml.load`): Python
binds a **bare** dotted import (`import a.b.c`, no alias) to its top segment only
(`a`), and `a` keeps meaning exactly `a` — not `a.b.c` — because Python attaches the
submodule chain to `a` as attributes rather than rebinding the name. So `a.foo(...)`
after `import a.b.c` is already fully qualified as written; no rewrite is needed, and
rewriting it to `a.b.c.foo` would be wrong. An **alias** (`import a.b.c as x`,
`from a.b import c as x`) is the opposite case: Python binds `x` to the deepest target
directly, so every call through `x` has to be rewritten to the real path. The two
branches below exist because of that difference, not for symmetry's sake.
"""

from __future__ import annotations

import tree_sitter_python as tspython
from tree_sitter import Language, Node, Parser

PY_LANGUAGE = Language(tspython.language())
_PARSER = Parser(PY_LANGUAGE)

CallSite = tuple[str, str, int]  # (package, symbol, 1-based line)


def _text(node: Node) -> str:
    return node.text.decode("utf-8", errors="replace") if node.text is not None else ""


def _bind_name_entry(
    bindings: dict[str, str], entry: Node, *, from_module: str | None
) -> None:
    """One `name` field of an `import_statement`/`import_from_statement` — either a
    bare `dotted_name` or an `aliased_import` (`… as …`). See the module docstring for
    why the bare case does not rewrite to the module's full target."""
    if entry.type == "dotted_name":
        full = _text(entry)
        if from_module is None:
            # `import a.b.c`: only the top segment is bound, and it is bound to itself.
            bound = full.split(".", 1)[0]
            bindings[bound] = bound
        else:
            # `from m import n`: `n` is always a single identifier here.
            bindings[full] = f"{from_module}.{full}"
    elif entry.type == "aliased_import":
        name_node = entry.child_by_field_name("name")
        alias_node = entry.child_by_field_name("alias")
        if name_node is None or alias_node is None:
            return
        base = _text(name_node)
        qualified = f"{from_module}.{base}" if from_module is not None else base
        bindings[_text(alias_node)] = qualified


def _import_bindings(root: Node) -> dict[str, str]:
    """alias/name in this file -> its fully qualified dotted module path."""
    bindings: dict[str, str] = {}

    def walk(node: Node) -> None:
        if node.type == "import_statement":
            for entry in node.children_by_field_name("name"):
                _bind_name_entry(bindings, entry, from_module=None)
        elif node.type == "import_from_statement":
            module_node = node.child_by_field_name("module_name")
            if module_node is not None:
                module = _text(module_node)
                for entry in node.children_by_field_name("name"):
                    _bind_name_entry(bindings, entry, from_module=module)
        for child in node.children:
            walk(child)

    walk(root)
    return bindings


def _dotted_call_path(func: Node) -> tuple[str, list[str]] | None:
    """`base.attr1.attr2` (possibly zero attrs for a bare call) or `None` when the
    callee is not a name or attribute chain this file could have imported (e.g. a
    subscript or a call result)."""
    if func.type == "identifier":
        return _text(func), []
    if func.type == "attribute":
        obj = func.child_by_field_name("object")
        attr = func.child_by_field_name("attribute")
        if obj is None or attr is None:
            return None
        base = _dotted_call_path(obj)
        if base is None:
            return None
        base_name, attrs = base
        return base_name, [*attrs, _text(attr)]
    return None


def extract(source: bytes) -> list[CallSite]:
    """DT-5: every `(package, symbol, line)` this file's imports can explain.

    Never raises on content tree-sitter itself tolerates (it is error-recovering by
    design); a genuinely unreadable byte sequence still parses into *some* tree, just
    one with fewer resolvable calls.
    """
    tree = _PARSER.parse(source)
    bindings = _import_bindings(tree.root_node)
    rows: list[CallSite] = []

    def walk(node: Node) -> None:
        if node.type == "call":
            func = node.child_by_field_name("function")
            if func is not None:
                resolved = _dotted_call_path(func)
                if resolved is not None:
                    base_name, attrs = resolved
                    qualified = bindings.get(base_name)
                    if qualified is not None:
                        symbol = ".".join([qualified, *attrs]) if attrs else qualified
                        package = qualified.split(".", 1)[0]
                        rows.append((package, symbol, node.start_point.row + 1))
        for child in node.children:
            walk(child)

    walk(tree.root_node)
    return rows
