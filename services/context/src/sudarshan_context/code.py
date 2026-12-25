"""CR-1 — what a file's code says: names from the package, objects, functions.

The same parser and versions as the twin (`sudarshan_twin.call_sites_*`), and the same
reading of imports: a test compares the two. This one also needs what the twin does not
store: import lines, objects made from the package, and the function around a line.

The files are a stranger's. The tree is walked with a list and not with recursion, since
200,000 open brackets are a legal file. Reading has a time limit for each file and for
the repo; a file that hits it gives nothing, and says so in `problem`.
"""

from __future__ import annotations

import re
import warnings
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import PurePosixPath

import tree_sitter_javascript
import tree_sitter_python
import tree_sitter_typescript
from tree_sitter import Language, Node, Parser

MAX_FILE_SECONDS = 2.0
_MAX_IMPORTS = 100  # lines, in one file
_NODES_BETWEEN_CHECKS = 1_000
_MAX_NAME = 1_000  # bytes
_MAX_STEPS = 50  # from a value to the name it starts from

_PYTHON = Language(tree_sitter_python.language())
_JAVASCRIPT = Language(tree_sitter_javascript.language())
_TYPESCRIPT = Language(tree_sitter_typescript.language_typescript())
_TSX = Language(tree_sitter_typescript.language_tsx())
_LANGUAGES = {
    ".py": _PYTHON,
    **dict.fromkeys((".js", ".jsx", ".mjs", ".cjs"), _JAVASCRIPT),
    **dict.fromkeys((".ts", ".mts", ".cts"), _TYPESCRIPT),
    ".tsx": _TSX,
}


@dataclass
class Code:
    names: set[str] = field(default_factory=set)
    import_lines: list[int] = field(default_factory=list)
    made: dict[str, set[int]] = field(default_factory=dict)  # name -> where it is made
    functions: dict[int, str] = field(default_factory=dict)  # wanted line -> its name
    defined: dict[str, set[int]] = field(default_factory=dict)  # those -> where
    ambiguous: list[int] = field(default_factory=list)  # `from google import cloud`
    problem: str = ""


class _OutOfTime(Exception):
    pass


class CodeReader:
    def __init__(
        self, roots: set[str], seconds: float, now: Callable[[], float]
    ) -> None:
        self._roots, self._now, self._end = roots, now, now() + seconds

    @staticmethod
    def reads(file: str) -> bool:
        return PurePosixPath(file).suffix in _LANGUAGES

    def read(self, file: str, source: str, wanted: set[int]) -> Code:
        """`wanted` are the lines whose function is asked for."""
        started = self._now()
        end = min(self._end, started + MAX_FILE_SECONDS)
        try:
            root = _parse(file, source, end - started)
            # `lodash.merge` is another npm package; `lxml.html` is a part of lxml.
            separator = "." if file.endswith(".py") else "/"
            code = _Walk(self._roots, separator, wanted, self._nodes(root, end)).code
        except _OutOfTime:
            return Code(problem="out of time")
        if root.has_error:
            # The parser goes on after an error, so the rest of the file still counts.
            code.problem = "syntax errors"
        return code

    def _nodes(self, root: Node, end: float) -> Iterator[Node]:
        """Every node, a parent before its children, in the order of the text."""
        waiting = [root]
        count = 0
        while waiting:
            if count % _NODES_BETWEEN_CHECKS == 0 and self._now() > end:
                raise _OutOfTime
            count += 1
            node = waiting.pop()
            yield node
            waiting.extend(reversed(node.named_children))


def _parse(file: str, source: str, seconds: float) -> Node:
    if seconds <= 0:
        raise _OutOfTime
    language = _LANGUAGES[PurePosixPath(file).suffix]
    with warnings.catch_warnings():
        # Its replacement, a progress callback, crashes the process in 0.25.0.
        warnings.simplefilter("ignore", DeprecationWarning)
        parser = Parser(language, timeout_micros=max(1, int(seconds * 1_000_000)))
    try:
        return parser.parse(source.encode("utf-8", errors="replace")).root_node
    except ValueError as error:  # "Parsing failed": the time was up
        raise _OutOfTime from error


def _text(node: Node | None) -> str:
    # Only names are asked for. A copy of all the text at every level would be slow.
    if node is None or node.end_byte - node.start_byte > _MAX_NAME:
        return ""
    if node.text is None:
        return ""
    return node.text.decode("utf-8", errors="replace")


def _line(node: Node) -> int:
    return node.start_point.row + 1


_NAME = re.compile(r"[\w$]+")
_WRAPPERS = {
    "parenthesized_expression",
    "non_null_expression",
    "as_expression",
    "satisfies_expression",
}
# Node type -> the field that leads to the first name: `a` in `a.b(c)[d]`.
_LEADS_TO = {
    "call": "function",
    "call_expression": "function",
    "new_expression": "constructor",
    "attribute": "object",
    "member_expression": "object",
    "subscript": "value",
    "subscript_expression": "object",
    "assignment": "right",
    "assignment_expression": "right",
}
_EITHER = {"or", "and", "||", "&&", "??"}
_FUNCTIONS = {
    "function_definition",
    "function_declaration",
    "generator_function_declaration",
    "method_definition",
}
_CLASSES = {
    "class_definition",
    "class_declaration",
    "abstract_class_declaration",
    "class",  # one that is a value: `const A = class { }`
}
_FUNCTION_VALUES = {
    "arrow_function",
    "function_expression",
    "generator_function",
    "lambda",
}
# Node type -> the fields with the new name and with its value.
_GIVES_A_NAME = {
    "assignment": ("left", "right"),
    "named_expression": ("name", "value"),
    "variable_declarator": ("name", "value"),
    "assignment_expression": ("left", "right"),
    "field_definition": ("property", "value"),
    "public_field_definition": ("name", "value"),
    "pair": ("key", "value"),
}
_PATTERNS = {
    "pattern_list",
    "tuple_pattern",
    "list_pattern",
    "tuple",
    "list",
    "as_pattern_target",
    "object_pattern",
    "array_pattern",
    "rest_pattern",
    "list_splat_pattern",
}


def _inside(node: Node) -> Node | None:
    """One step into parentheses, a type assertion or `await`; None if it is none."""
    first = node.type in _WRAPPERS
    if not first and node.type not in ("type_assertion", "await", "await_expression"):
        return None
    inner = [child for child in node.named_children if child.type != "comment"]
    return inner[0 if first else -1] if inner else None


def _first_name(node: Node | None) -> tuple[str, str]:
    """What a value starts from: `html` in `html.parse(x)`, or a module: `require('m')`.

    The number of steps is limited: `a=a=a=...` would otherwise be walked once from
    every `a`, and the clock is only looked at between nodes.
    """
    for _ in range(_MAX_STEPS):
        if node is None:
            break
        if node.type == "identifier":
            return _text(node), ""
        if module := _loaded_by(node):
            return "", module
        if node.type in ("binary_expression", "boolean_operator"):
            if _text(node.child_by_field_name("operator")) not in _EITHER:
                break
            node = node.child_by_field_name("left")
        elif node.type in _LEADS_TO:
            node = node.child_by_field_name(_LEADS_TO[node.type])
        else:
            node = _inside(node)
    return "", ""


def _dotted(node: Node | None) -> str:
    """`google.cloud.x` of `google.cloud.x(a).b`"""
    path = ""
    for _ in range(_MAX_STEPS):
        if node is None:
            break
        if node.type in ("attribute", "identifier"):
            text = _text(node)
            if not path and re.fullmatch(r"[\w.]+", text):
                path = text  # the longest one: what follows is a part of it
        if node.type == "boolean_operator":
            node = node.child_by_field_name("left")
        elif node.type in _LEADS_TO:
            node = node.child_by_field_name(_LEADS_TO[node.type])
        else:
            node = _inside(node)
    return path


def _new_names(target: Node) -> set[str]:
    """`a` and `c` in `{ a, b: c }`; `x` in `self.x` and `this.x`."""
    names = set()
    waiting: list[Node | None] = [target]
    while waiting:
        node = waiting.pop()
        if node is None:
            continue
        if node.type in _PATTERNS:
            waiting.extend(node.named_children)
        elif node.type == "pair_pattern":
            waiting.append(node.child_by_field_name("value"))
        elif node.type in ("assignment_pattern", "object_assignment_pattern"):
            waiting.append(node.child_by_field_name("left"))
        elif node.type in ("attribute", "member_expression"):
            if _text(node.child_by_field_name("object")) in ("self", "this"):
                last = "attribute" if node.type == "attribute" else "property"
                names.add(_text(node.child_by_field_name(last)))
        else:
            names.add(_text(node))
    return {name.lstrip("#") for name in names if _NAME.fullmatch(name.lstrip("#"))}


def _quoted(node: Node | None) -> str:
    if node is None or node.type != "string":
        return ""
    parts = (c for c in node.named_children if c.type == "string_fragment")
    return _text(next(parts, None))


def _loader_call(node: Node | None) -> Node | None:
    """The `require('m')` or `import('m')` that a value is, or is a member of."""
    for _ in range(_MAX_STEPS):
        if node is None or _loaded_by(node):
            return node
        if node.type == "member_expression":
            node = node.child_by_field_name("object")
        else:
            node = _inside(node)
    return None


def _loaded_by(node: Node) -> str:
    if node.type != "call_expression":
        return ""
    function = node.child_by_field_name("function")
    arguments = node.child_by_field_name("arguments")
    if function is None or arguments is None:
        return ""
    if function.type != "import" and _text(function) != "require":
        return ""
    strings = (c for c in arguments.named_children if c.type == "string")
    return _quoted(next(strings, None))


class _Walk:
    def __init__(
        self,
        roots: set[str],
        separator: str,
        wanted: set[int],
        nodes: Iterator[Node],
    ) -> None:
        self.roots, self.separator = roots, separator
        self.code = Code()
        self.lines: set[int] = set()
        self.unclear: set[int] = set()
        # `google` -> all that `import google.a`, `import google.b` bring in with it.
        self.whole: dict[str, set[str]] = {}
        self.bound: dict[str, str] = {}  # name -> module; as in the twin, the last wins
        self.values: list[tuple[set[str], str, str, str, int]] = []
        places: list[tuple[str, int]] = []
        self.class_names: dict[int, str] = {}  # where a class without a name starts
        self.seen: set[int] = set()  # `require` calls that belong to a declaration
        classes: list[tuple[int, str]] = []
        functions: list[tuple[int, int, str]] = []
        for node in nodes:
            while classes and classes[-1][0] <= node.start_byte:
                classes.pop()
            if node.type in _CLASSES:
                name = _text(node.child_by_field_name("name"))
                name = name or self.class_names.get(node.start_byte, "")
                classes.append((node.end_byte, name))
                places.append((name, _line(node)))
            self._import(node)
            self._value(node)
            name = _function_name(node)
            if name in ("__init__", "constructor") and classes:
                name = classes[-1][1]  # others write `Page(x)`, not `__init__(x)`
            if name:
                functions.append((_line(node), node.end_point.row + 1, name))
                places.append((name, _line(node)))
        self._finish(functions, wanted)
        asked = set(self.code.functions.values())
        for name, line in places:
            if name in asked:
                self.code.defined.setdefault(name, set()).add(line)

    def _finish(self, functions: list[tuple[int, int, str]], wanted: set[int]) -> None:
        code = self.code
        code.names = {
            name
            for name, module in self.bound.items()
            if any(map(self._ours, self.whole.get(name, {module})))
        }
        code.import_lines = sorted(self.lines)[:_MAX_IMPORTS]
        code.ambiguous = sorted(self.unclear - self.lines)[:_MAX_IMPORTS]
        for names, source, module, path, line in self.values:
            if source in self.whole and source not in self.roots:
                # The name is shared: `google.auth.default()` is another package.
                follows = source in code.names and self._ours(path)
            else:
                follows = source in code.names or self._ours(module)
            if follows or source in code.made:
                for name in names - code.names:
                    code.made.setdefault(name, set()).add(line)
        # One pass over both lists: the function that opened last and is still open.
        opened: list[tuple[int, str]] = []
        coming = iter([*functions, None])
        following = next(coming)
        for line in sorted(wanted):
            while following is not None and following[0] <= line:
                while opened and opened[-1][0] < following[0]:
                    opened.pop()
                opened.append((following[1], following[2]))
                following = next(coming)
            while opened and opened[-1][0] < line:
                opened.pop()
            if opened:
                code.functions[line] = opened[-1][1]

    def _ours(self, module: str) -> bool:
        return module in self.roots or any(
            module.startswith(root + self.separator) for root in self.roots
        )

    def _bind(self, module: str, line: int, names: set[str]) -> None:
        for name in names:
            self.bound[name] = module
            self.whole.pop(name, None)  # a new meaning; `_import` adds to the old one
        if self._ours(module):
            self.lines.add(line)
        elif self._holds_ours(module):
            self.unclear.add(line)

    def _holds_ours(self, module: str) -> bool:
        """`google.cloud`, if `google.cloud.storage` is the package."""
        return (
            self.separator == "."
            and module != ""
            and any(root.startswith(f"{module}.") for root in self.roots)
        )

    def _import(self, node: Node) -> None:
        source = node.child_by_field_name("source")
        if node.type == "import_statement" and source is None:
            for entry in node.children_by_field_name("name"):
                alias = _text(entry.child_by_field_name("alias"))
                module = _text(entry.child_by_field_name("name")) or _text(entry)
                # `import a.b` binds `a`, `import a.b as c` binds `c`.
                name = alias or module.split(".", 1)[0]
                before = self.whole.get(name, set())
                self._bind(module, _line(node), {name})
                if not alias and ("." in module or before):
                    self.whole[name] = before | {module}
        elif node.type == "import_from_statement":
            module = _text(node.child_by_field_name("module_name"))
            if any(child.type == "wildcard_import" for child in node.named_children):
                self._bind(module, _line(node), set())
            for entry in node.children_by_field_name("name"):
                name = _text(entry.child_by_field_name("name")) or _text(entry)
                alias = _text(entry.child_by_field_name("alias"))
                self._bind(f"{module}.{name}", _line(node), {alias or name})
        elif node.type in ("import_statement", "import_require_clause"):
            self._bind(_quoted(source), _line(node), _import_names(node))
        elif node.type == "export_statement" and source is not None:
            self._bind(_quoted(source), _line(node), set())
        elif node.type in ("lexical_declaration", "variable_declaration"):
            for declared in node.named_children:
                loader = _loader_call(declared.child_by_field_name("value"))
                target = declared.child_by_field_name("name")
                if loader is not None and target is not None:
                    names = _required_names(target)
                    self._bind(_loaded_by(loader), _line(node), names)
                    self.seen.add(loader.start_byte)
        elif node.type == "call_expression" and node.start_byte not in self.seen:
            self._bind(_loaded_by(node), _line(node), set())

    def _value(self, node: Node) -> None:
        if node.type == "with_item":
            managed = node.child_by_field_name("value")
            if managed is None or managed.type != "as_pattern":
                return
            target = managed.child_by_field_name("alias")
            value = managed.named_children[0]
        elif node.type in _GIVES_A_NAME and node.type != "pair":
            left, right = _GIVES_A_NAME[node.type]
            target = node.child_by_field_name(left)
            found = node.child_by_field_name(right)
            if found is None:
                return
            value = found
        else:
            return
        if target is None:
            return
        names = _new_names(target)
        if value.type == "class" and len(names) == 1:
            self.class_names[value.start_byte] = next(iter(names))
        source, module = _first_name(value)
        if source or module:
            path = _dotted(value) if source in self.whole else ""
            self.values.append((names, source, module, path, _line(node)))


def _import_names(node: Node) -> set[str]:
    """The names in `import x, { a, b as c } from` and in `import x = require()`."""
    names = {_text(child) for child in node.children if child.type == "identifier"}
    for clause in (c for c in node.children if c.type == "import_clause"):
        for child in clause.children:
            if child.type == "identifier":
                names.add(_text(child))
            elif child.type == "namespace_import" and child.named_children:
                names.add(_text(child.named_children[-1]))
            elif child.type == "named_imports":
                for each in child.named_children:
                    alias = _text(each.child_by_field_name("alias"))
                    names.add(alias or _text(each.child_by_field_name("name")))
    return {name for name in names if _NAME.fullmatch(name)}


def _required_names(target: Node) -> set[str]:
    """Like the twin: `x`, or the plain names in `{ a, b: c }`; not `{ d = 1 }`."""
    if target.type == "identifier":
        return {_text(target)}
    names = set()
    if target.type == "object_pattern":
        for entry in target.named_children:
            if entry.type == "pair_pattern":
                names.add(_text(entry.child_by_field_name("value")))
            elif entry.type == "shorthand_property_identifier_pattern":
                names.add(_text(entry))
    return {name for name in names if _NAME.fullmatch(name)}


def _function_name(node: Node) -> str:
    if node.type in _FUNCTIONS:
        target = node.child_by_field_name("name")
    elif node.type in _GIVES_A_NAME:
        left, right = _GIVES_A_NAME[node.type]
        value = node.child_by_field_name(right)
        if value is None or value.type not in _FUNCTION_VALUES:
            return ""
        target = node.child_by_field_name(left)
        if target is not None and target.type == "member_expression":
            target = target.child_by_field_name("property")
    else:
        return ""
    name = _text(target).lstrip("#")
    return name if _NAME.fullmatch(name) else ""
