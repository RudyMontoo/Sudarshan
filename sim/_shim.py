"""Forwarding for the `sim/sim*.py` entry points, moved to `tests/design/` by P0-8.

The seven simulations are pytest tests now (F0-10). The old paths are still named by
`specs/01-sensor-mesh.md:80`, `specs/03-filters.md:44`, `specs/06-guardrail-shield.md:48`,
`docs/DECISIONS.md:35` and `docs/PRD.md:227`, so each one stays as a shim that runs its
test. One implementation, one set of numbers, nothing to keep in sync.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def forward(script: str, test_name: str) -> int:
    """Run the design test that replaced `script`, and return its exit code."""
    print(f"{script} → pytest tests/design -k {test_name}  (moved by P0-8, F0-10)")
    return subprocess.call(
        [
            "uv",
            "run",
            "pytest",
            "tests/design",
            "-m",
            "slow",
            "-v",
            "-k",
            test_name,
        ],
        cwd=REPO_ROOT,
    )


def main(test_name: str) -> None:
    """Entry point for a shim: forward, then exit with the test's own status."""
    sys.exit(forward(Path(sys.argv[0]).name, test_name))
