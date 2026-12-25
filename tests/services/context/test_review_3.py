"""CR-1 — the small problems that the third review found, one test for each."""

from __future__ import annotations

import time

import pytest
from sudarshan_common.models import PackageSubject
from sudarshan_context.code import Code, CodeReader
from sudarshan_context.names import code_words
from sudarshan_context.pack import Call

from tests.services.context.test_context_pack import EVENT, pack, shown
from tests.services.context.test_limits import build


def read(source: str, file: str, root: str) -> Code:
    return CodeReader({root}, 10, time.monotonic).read(file, source, set())


@pytest.mark.parametrize("text", ["a" * 300_000, "a$" * 150_000, "`" * 300_000])
def test_cr1_one_long_word_in_an_advisory_does_not_stall(text: str) -> None:
    started = time.monotonic()
    code_words(text)
    assert time.monotonic() - started < 1


@pytest.mark.parametrize("file", ["a.py", "a.js"])
def test_cr1_a_long_chain_of_assignments_does_not_stall(file: str) -> None:
    started = time.monotonic()
    read("import lxml\n" + "a=" * 100_000 + "b", file, "lxml")
    assert time.monotonic() - started < 3.5


def test_cr1_a_function_that_the_event_names_is_searched_for() -> None:
    subject = EVENT.subject
    assert isinstance(subject, PackageSubject)
    named = subject.model_copy(update={"symbols": ["lxml.html.clean.clean_html", "go"]})
    event = EVENT.model_copy(update={"subject": named})
    files = {"a.py": "clean_html(y)\n", "b.py": "go(y)\n"}
    assert {s.file for s in build(event, files=files).snippets} == {"a.py", "b.py"}


def test_cr1_a_dot_in_an_npm_name_is_another_package() -> None:
    source = "const merge = require('lodash.merge'); const x = merge(a)"
    assert read(source, "a.js", "lodash") == Code()
    assert read("import lodash.merge", "a.py", "lodash").names == {"lodash"}
    assert read("import m from 'lodash/merge'", "a.js", "lodash").names == {"m"}


@pytest.mark.parametrize(
    ("source", "name"),
    [
        ("const io = require('ws')(server)", "io"),
        ("const vm = new (require('ws').VM)()", "vm"),
        ("let vm; vm = require('ws').make()", "vm"),
        ("class A { vm = require('ws').make() }", "vm"),
    ],
)
def test_cr1_an_object_made_right_from_a_require_is_followed(
    source: str, name: str
) -> None:
    code = read(source, "a.js", "ws")
    assert name in code.names | set(code.made)
    assert read(source, "a.js", "other") == Code()


@pytest.mark.parametrize(
    "use", ["    yield from tidy(body)", "x = tidy(body)  # from user, not require"]
)
def test_cr1_a_caller_next_to_the_word_from_is_shown(use: str) -> None:
    lib = "from lxml import html\ndef tidy(x):\n    html.parse(x)\n"
    web = "from lib import tidy\n" + "\n" * 30 + use + "\n"
    result = pack(
        {"lib.py": lib, "web.py": web}, [Call("lxml.html.parse", "lib.py", 3)]
    )
    assert "web.py:32" in shown(result)


@pytest.mark.parametrize(
    "head", ["module.exports = class Cleaner {", "const Cleaner = class {"]
)
def test_cr1_a_constructor_in_a_class_expression_has_the_name_of_the_class(
    head: str,
) -> None:
    source = f"{head}\n constructor(x) {{\n  h.set(x)\n }}\n}}"
    reader = CodeReader({"h"}, 10, time.monotonic)
    assert reader.read("a.js", source, {3}).functions == {3: "Cleaner"}


def test_cr1_short_names_count_when_they_are_quoted_or_called() -> None:
    assert code_words("Pollution in `_.set` and zip(x), fix the bug now") == {
        "set",
        "zip",
    }


def test_cr1_only_a_fence_on_its_own_line_is_an_attack_example() -> None:
    assert code_words("Use ```clean_html()``` with care") == {"clean_html"}
    fenced = "Call `clean_html`.\n```js\nevil_code()\n```\nThen some_name."
    assert code_words(fenced) == {"clean_html", "some_name"}
