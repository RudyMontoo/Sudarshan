"""Mark every design-scale test `slow` (F0-10).

The marker is applied here rather than written on each test, so a new module in
this package cannot land in `make check`'s fast path by forgetting a decorator.
`pyproject.toml` deselects `slow` by default; `make test-design` selects it.

A `pytest_collection_modifyitems` hook in a non-root conftest is still handed the
*whole* session's item list, so it filters by path: without that, every fast test
in `tests/` would be marked slow and `make check` would silently run nothing.
`tests/test_design_suite.py` asserts both halves of that.
"""

from __future__ import annotations

import pytest

DESIGN_DIR = __file__.rsplit("/", 1)[0]


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    for item in items:
        if str(item.path).startswith(DESIGN_DIR):
            item.add_marker(pytest.mark.slow)
