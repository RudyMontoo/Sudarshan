"""DT-5 — JS and TypeScript call sites via tree-sitter.

Same two-pass shape as `call_sites_python.py`: build an alias table from every import
form, then resolve every call's callee against it. Unlike Python's bare `import a.b.c`,
every JS binding form (default, namespace, named, and both `require` shapes) introduces
a name the importer chose, never a name that already equals its own module string — so
every binding here rewrites to the real module, with no "bare import" shortcut.

Import forms covered (ES modules and CommonJS, both "resolved within the file" per
DT-5):
* `import x from 'm'`            → `x` -> module `m`
* `import * as x from 'm'`       → `x` -> module `m`
* `import { a } from 'm'`        → `a` -> `m.a`
* `import { a as b } from 'm'`   → `b` -> `m.a`
* `const x = require('m')`       → `x` -> module `m`
* `const { a } = require('m')`   → `a` -> `m.a`
* `const { a: b } = require('m')`→ `b` -> `m.a`
* `import x = require('m')`      → `x` -> module `m` (TypeScript only)
* `await import('m')`            → like `require('m')`, in every shape above

A loaded module can also be used in place: `require('m').a()`. Its `default` member is
the module itself, because `import x from 'm'` already is. A bare `import('m')` is only
a promise, so `import('m').then(m => m.a())` is not followed.

Both `f(...)` and `new F(...)` are call sites, and are stored the same way: a flaw in a
class is reached by constructing it, and FI-4 matches on the symbol, not on how it was
invoked.

TypeScript shares this code because its grammar extends the JavaScript one and keeps
the node names used here. It needs its own parsers all the same: the JavaScript grammar
reads `load<T>(a)` as two comparisons and reports no error, so the call would vanish
silently. `.tsx` is a third grammar because `<T>x` is a type assertion in `.ts` and a
JSX tag there.

`package` is the module string exactly as written (`"@babel/core"`, `"lodash/debounce"`)
— never split on `/`, because npm's own package identity includes scope and subpath,
unlike Python's dotted module path (same "raw, no normalisation" choice as the Python
extractor, for symmetry).
"""

from __future__ import annotations

import tree_sitter_javascript as tsjavascript
import tree_sitter_typescript as tstypescript
from tree_sitter import Language, Node, Parser

JAVASCRIPT_LANGUAGE = Language(tsjavascript.language())
_PARSER = Parser(JAVASCRIPT_LANGUAGE)
_TYPESCRIPT_PARSER = Parser(Language(tstypescript.language_typescript()))
_TSX_PARSER = Parser(Language(tstypescript.language_tsx()))

CallSite = tuple[str, str, int]  # (package, symbol, 1-based line)
Binding = tuple[str, str]  # (package, qualified symbol prefix)

# Node type -> the grammar's field holding what is being called or constructed.
_CALLEE_FIELD = {"call_expression": "function", "new_expression": "constructor"}

# Wrappers that leave the run-time value alone: `(x)`, `x!`, `x as T`, `x satisfies T`.
_VALUE_FIRST_WRAPPERS = frozenset(
    {
        "parenthesized_expression",
        "non_null_expression",
        "as_expression",
        "satisfies_expression",
    }
)


def _text(node: Node) -> str:
    return node.text.decode("utf-8", errors="replace") if node.text is not None else ""


def _unwrap(node: Node) -> Node:
    """The expression inside any parentheses and type assertions around it."""
    while True:
        inner = [c for c in node.named_children if c.type != "comment"]
        if node.type in _VALUE_FIRST_WRAPPERS and inner:
            node = inner[0]
        elif node.type == "type_assertion" and inner:
            node = inner[-1]  # `<T>x`: the type comes first
        else:
            return node


def _module_string(string_node: Node) -> str | None:
    for child in string_node.named_children:
        if child.type == "string_fragment":
            return _text(child)
    return None


def _member(binding: Binding, name: str) -> Binding:
    """What `x.name` is, when `x` is `binding`."""
    package, symbol = binding
    if name == "default" and symbol == package:
        return binding
    return package, f"{symbol}.{name}"


def _loaded_module(call: Node, loader: str) -> Binding | None:
    """The module in `require('m')` or `import('m')`; `loader` is the callee's type."""
    func = call.child_by_field_name("function")
    arguments = call.child_by_field_name("arguments")
    if func is None or arguments is None or func.type != loader:
        return None
    if loader == "identifier" and _text(func) != "require":
        return None
    string = next((c for c in arguments.named_children if c.type == "string"), None)
    module = _module_string(string) if string is not None else None
    return (module, module) if module is not None else None


def _resolve(node: Node, bindings: dict[str, Binding]) -> Binding | None:
    """The package and symbol an expression names, or None if no import explains it."""
    node = _unwrap(node)
    if node.type == "identifier":
        return bindings.get(_text(node))
    if node.type == "member_expression":
        obj = node.child_by_field_name("object")
        prop = node.child_by_field_name("property")
        base = _resolve(obj, bindings) if obj is not None else None
        return _member(base, _text(prop)) if base and prop is not None else None
    if node.type == "call_expression":
        return _loaded_module(node, "identifier")
    if node.type == "await_expression" and node.named_children:
        awaited = _unwrap(node.named_children[-1])
        if awaited.type == "call_expression":
            return _loaded_module(awaited, "import")
    return None


def _bind_import_clause(
    bindings: dict[str, Binding], clause: Node, module: str
) -> None:
    for child in clause.children:
        if child.type == "identifier":
            # `import x from 'm'`
            bindings[_text(child)] = (module, module)
        elif child.type == "namespace_import":
            # `import * as x from 'm'` — the only named child is the alias identifier.
            named = child.named_children
            if named:
                bindings[_text(named[-1])] = (module, module)
        elif child.type == "named_imports":
            for spec in child.named_children:
                if spec.type != "import_specifier":
                    continue
                name_node = spec.child_by_field_name("name")
                if name_node is None:
                    continue
                member = _text(name_node)
                alias_node = spec.child_by_field_name("alias")
                local = _text(alias_node) if alias_node is not None else member
                bindings[local] = _member((module, module), member)


def _bind_declarator(bindings: dict[str, Binding], declarator: Node) -> None:
    value = declarator.child_by_field_name("value")
    # No bindings: only a module loaded right here counts, not a copy of another name.
    loaded = _resolve(value, {}) if value is not None else None
    if loaded is None:
        return

    name_node = declarator.child_by_field_name("name")
    if name_node is None:
        return
    if name_node.type == "identifier":
        # `const x = require('m')`
        bindings[_text(name_node)] = loaded
    elif name_node.type == "object_pattern":
        for entry in name_node.named_children:
            if entry.type == "pair_pattern":
                # `const { a: b } = require('m')`
                key = entry.child_by_field_name("key")
                value_node = entry.child_by_field_name("value")
                if key is None or value_node is None:
                    continue
                bindings[_text(value_node)] = _member(loaded, _text(key))
            elif entry.type == "shorthand_property_identifier_pattern":
                # `const { a } = require('m')`
                member = _text(entry)
                bindings[member] = _member(loaded, member)


def _bind_import_require(bindings: dict[str, Binding], clause: Node) -> None:
    # `import x = require('m')`
    source_node = clause.child_by_field_name("source")
    name_node = next((c for c in clause.children if c.type == "identifier"), None)
    if source_node is None or name_node is None:
        return
    module = _module_string(source_node)
    if module is not None:
        bindings[_text(name_node)] = (module, module)


def _import_bindings(root: Node) -> dict[str, Binding]:
    bindings: dict[str, Binding] = {}

    def walk(node: Node) -> None:
        if node.type == "import_statement":
            source_node = node.child_by_field_name("source")
            clause = next((c for c in node.children if c.type == "import_clause"), None)
            if source_node is not None and clause is not None:
                module = _module_string(source_node)
                if module is not None:
                    _bind_import_clause(bindings, clause, module)
        elif node.type == "import_require_clause":
            _bind_import_require(bindings, node)
        elif node.type == "variable_declarator":
            _bind_declarator(bindings, node)
        for child in node.children:
            walk(child)

    walk(root)
    return bindings


def _extract(source: bytes, parser: Parser) -> list[CallSite]:
    tree = parser.parse(source)
    bindings = _import_bindings(tree.root_node)
    rows: list[CallSite] = []

    def walk(node: Node) -> None:
        callee_field = _CALLEE_FIELD.get(node.type)
        if callee_field is not None:
            callee = node.child_by_field_name(callee_field)
            resolved = _resolve(callee, bindings) if callee is not None else None
            if resolved is not None:
                rows.append((*resolved, node.start_point.row + 1))
        for child in node.children:
            walk(child)

    walk(tree.root_node)
    return rows


def extract(source: bytes) -> list[CallSite]:
    """DT-5: every `(package, symbol, line)` this file's imports can explain."""
    return _extract(source, _PARSER)


def extract_typescript(source: bytes) -> list[CallSite]:
    """`extract` for `.ts`, `.mts` and `.cts`."""
    return _extract(source, _TYPESCRIPT_PARSER)


def extract_tsx(source: bytes) -> list[CallSite]:
    """`extract` for `.tsx`."""
    return _extract(source, _TSX_PARSER)
