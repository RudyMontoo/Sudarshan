"""F0-10 — the design-scale suite is wired up, and cannot silently stop running.

These tests are fast and run inside `make check`. They exist because every assertion
in `tests/design/` is worthless if the suite is never selected, or if the `slow`
marker leaks onto the fast tests and `make check` quietly runs nothing. P0-7 found the
same class of bug across `.claude/settings.json` and the hook scripts: two layers that
agree today and drift tomorrow.
"""

from __future__ import annotations

import re
import subprocess
import sys
from functools import lru_cache
from pathlib import Path

import pytest

from tests._support import REPO_ROOT, read_pyproject

DESIGN_DIR = REPO_ROOT / "tests" / "design"
SIM_DIR = REPO_ROOT / "sim"
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "design.yml"
MARKER = "slow"

# The seven ADRs `docs/DECISIONS.md` decided on 1,000,000 simulated cases each.
PORTED_ADRS: tuple[str, ...] = (
    "adr001",
    "adr002",
    "adr003",
    "adr004",
    "adr005",
    "adr006",
    "adr007",
)

# The `sim/` entry points the specs and docs still name, with the ADR each forwards to.
SIM_SHIMS: dict[str, str] = {
    "sim1_dedup.py": "adr001",
    "sim2_match.py": "adr002",
    "sim3_versions.py": "adr003",
    "sim4_burst.py": "adr004",
    "sim5_idempotency.py": "adr005",
    "sim6_cost.py": "adr006",
    "sim7_guard.py": "adr007",
}


def run_pytest(*args: str) -> subprocess.CompletedProcess[str]:
    """Collect-only runs, so these tests never pay for a 1M-case measurement."""
    return subprocess.run(
        [sys.executable, "-m", "pytest", *args],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


@lru_cache(maxsize=8)
def collected(*args: str) -> tuple[str, ...]:
    """Test ids pytest would run with the project's own defaults in force."""
    result = run_pytest("--collect-only", "-q", "--no-header", *args)
    assert result.returncode == 0, result.stdout + result.stderr
    return tuple(
        line for line in result.stdout.splitlines() if "::" in line and "test_" in line
    )


@lru_cache(maxsize=8)
def collected_ignoring_defaults(*args: str) -> tuple[str, ...]:
    """Test ids with `addopts` cleared, i.e. before `-m "not slow"` is applied.

    `-m` takes a single value, so asking for `-m slow` on top of the default would
    just replace it — and then "everything is marked" and "nothing is selected"
    would look identical. `-o addopts=` is the only honest baseline.
    """
    return collected("-o", "addopts=", *args)


def test_f0_10_design_tests_exist_one_per_ported_adr() -> None:
    """Each of ADR-001 … ADR-007 has a test named after it."""
    source = "\n".join(
        path.read_text(encoding="utf-8") for path in DESIGN_DIR.glob("test_*.py")
    )
    names = set(re.findall(r"^def (test_\w+)", source, re.MULTILINE))
    assert names, f"no tests found in {DESIGN_DIR}"
    for adr in PORTED_ADRS:
        assert any(name.startswith(f"test_{adr}_") for name in names), (
            f"{adr} has no test; ADR-00{adr[-1]} is unported"
        )


def test_f0_10_marker_is_registered_so_strict_markers_accepts_it() -> None:
    """`--strict-markers` is on (F0-4), so an unregistered marker is an error."""
    markers = read_pyproject(REPO_ROOT / "pyproject.toml")["tool"]["pytest"][
        "ini_options"
    ]["markers"]
    assert any(entry.split(":")[0].strip() == MARKER for entry in markers)


def test_f0_10_default_run_deselects_the_design_suite() -> None:
    """`make check` must not pay for 1M cases: the default addopts deselect them."""
    addopts = read_pyproject(REPO_ROOT / "pyproject.toml")["tool"]["pytest"][
        "ini_options"
    ]["addopts"]
    assert "-m" in addopts
    # The expression gained `and not integration` in P1-1, when compose-backed tests
    # arrived and `make check` had to stay offline for the same reason it stays fast.
    # Asserted as "deselects slow", not as one exact string, so another offline-only
    # marker can be added later without this test having to be rewritten — but it still
    # fails if `not slow` is ever dropped.
    expression = addopts[addopts.index("-m") + 1]
    assert f"not {MARKER}" in expression

    # Proof rather than inference: a default collection finds nothing under design/.
    assert not [line for line in collected() if "tests/design/" in line]


def test_f0_10_every_design_test_carries_the_marker() -> None:
    """`-m slow` must select the whole suite, including a module added later."""
    everything = collected_ignoring_defaults("tests/design")
    assert everything, "tests/design collects nothing"

    selected = collected_ignoring_defaults("tests/design", "-m", MARKER)
    assert len(selected) == len(everything), (
        "a test under tests/design/ is not marked slow; conftest.py should mark it"
    )


def test_f0_10_marker_does_not_leak_onto_the_fast_suite() -> None:
    """The conftest hook sees every item in the session, so it filters by path.

    Measured with the filter removed: all 567 tests get the marker and the default
    run deselects every one of them. pytest then exits 5 (no tests collected) and
    `make check` exits 2, so the gate does not go green on an empty run — but the
    failure says "no tests collected", which points at pytest rather than at the
    conftest that caused it. This test names the cause.
    """
    fast = collected("tests", "-m", f"not {MARKER}")
    assert fast, "the default selection collects no tests at all"
    assert not [line for line in fast if "tests/design/" in line]
    # This very test is in the fast selection, which proves the filter works.
    assert any("test_design_suite.py" in line for line in fast)


def test_f0_10_make_test_design_selects_the_slow_suite() -> None:
    """`make test-design` is the documented way to run them (F0-4 keeps `check`)."""
    recipe = subprocess.run(
        ["make", "--dry-run", "test-design"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert recipe.returncode == 0, recipe.stderr
    assert "pytest" in recipe.stdout
    assert "tests/design" in recipe.stdout
    assert f"-m {MARKER}" in recipe.stdout

    check = subprocess.run(
        ["make", "--dry-run", "check"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert check.returncode == 0, check.stderr
    assert "test-design" not in check.stdout
    assert "tests/design" not in check.stdout


def test_f0_10_nightly_workflow_runs_the_suite() -> None:
    """docs/TESTING_STRATEGY.md:11 schedules the suite nightly."""
    import yaml

    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    # `on` is the YAML 1.1 boolean True once parsed, which is why this is not "on".
    triggers = workflow[True]
    assert "schedule" in triggers
    assert triggers["schedule"][0]["cron"].split()[1:] == ["3", "*", "*", "*"]
    assert "workflow_dispatch" in triggers
    # "+ on changes to those modules"
    assert "tests/design/**" in triggers["pull_request"]["paths"]

    steps = workflow["jobs"]["design"]["steps"]
    assert any(step.get("run") == "make test-design" for step in steps)
    assert workflow["permissions"] == {"contents": "read"}


def test_f0_10_workflow_pins_every_action_to_a_commit_sha() -> None:
    """Same rule as P0-6: a moving tag is a supply-chain hole (THREAT_MODEL LLM03)."""
    uses = re.findall(r"uses:\s*(\S+)", WORKFLOW.read_text(encoding="utf-8"))
    assert uses
    for ref in uses:
        _, _, pin = ref.partition("@")
        assert re.fullmatch(r"[0-9a-f]{40}", pin), f"{ref} is not pinned to a SHA"


def test_f0_10_sim_shims_forward_to_the_ported_tests() -> None:
    """`sim/` paths named by the specs still work, and hold no second copy.

    `docs/DECISIONS.md:3`, `docs/PRD.md:227`, `docs/KICKOFF_PROMPT.md:7`,
    `specs/01-sensor-mesh.md:80`, `specs/03-filters.md:44`,
    `specs/06-guardrail-shield.md:48` and roadmap P1-11 all name a `sim/` path.
    """
    for script, adr in SIM_SHIMS.items():
        text = (SIM_DIR / script).read_text(encoding="utf-8")
        assert "_shim" in text, f"{script} no longer forwards"
        assert f'main("test_{adr}' in text, f"{script} forwards to the wrong test"
        # The ported logic must not live in two places.
        assert "import numpy" not in text
        assert len(text.splitlines()) < 15, f"{script} looks like a second copy"

    runner = (SIM_DIR / "run_all.sh").read_text(encoding="utf-8")
    assert "make test-design" in runner
    assert "sim1_dedup" not in runner, "run_all.sh still loops over the old scripts"


@pytest.mark.parametrize("script", sorted(SIM_SHIMS))
def test_f0_10_sim_shim_names_a_test_that_exists(script: str) -> None:
    """A shim pointing at a renamed test would be a silent no-op."""
    text = (SIM_DIR / script).read_text(encoding="utf-8")
    match = re.search(r'main\("([^"]+)"\)', text)
    assert match, f"{script} has no forward target"
    target = match.group(1)
    matched = [
        line for line in collected_ignoring_defaults("tests/design") if target in line
    ]
    assert matched, f"{script} forwards to {target}, which collects nothing"


def test_f0_10_design_suite_is_inside_the_lint_and_type_bar() -> None:
    """`tests/design/` is checked by ruff and mypy; the old `sim/` was excluded."""
    config = read_pyproject(REPO_ROOT / "pyproject.toml")
    assert "tests" not in config["tool"]["ruff"]["extend-exclude"]
    assert all("tests" not in pattern for pattern in config["tool"]["mypy"]["exclude"])


def test_f0_10_no_measurement_writes_to_the_repo() -> None:
    """`sim/sim2_match.py` passed its fan-out to test 6 through `fanout.npy` on disk.

    The port passes it in memory and asserts the join instead, so a stale file can
    never feed ADR-006 numbers that no longer match ADR-002.
    """
    source = "\n".join(
        path.read_text(encoding="utf-8") for path in DESIGN_DIR.glob("*.py")
    )
    # Calls, not prose: `fanout.npy` is named in the docstrings that explain why it
    # is gone, so matching the bare filename would fail on its own documentation.
    for forbidden in ("np.save(", "np.load(", "open(", '".npy"', "'.npy'"):
        assert forbidden not in source, f"{forbidden} writes or reads state on disk"


def test_f0_10_seeds_are_fixed_so_the_adr_numbers_are_reproducible() -> None:
    """Exact-count assertions only hold if nothing draws from an unseeded source."""
    for path in sorted(DESIGN_DIR.glob("*.py")):
        text = path.read_text(encoding="utf-8")
        assert "default_rng()" not in text, f"{path.name} uses an unseeded generator"
        assert not re.search(r"\brandom\.random\(\)", text), (
            f"{path.name} uses the module-level `random`, which is not seeded here"
        )
        assert "time.time()" not in text, f"{path.name} seeds from the clock"


def test_f0_10_design_dir_is_a_package_so_imports_resolve() -> None:
    """`tests/` is a package (P0-1), so `tests.design` must be one too."""
    assert (DESIGN_DIR / "__init__.py").is_file()
    assert (DESIGN_DIR / "conftest.py").is_file()


def test_f0_10_old_sim_helper_holds_no_logic() -> None:
    """`sim/sim_common.py`'s seeds moved to `tests/design/_common.py`."""
    text = (SIM_DIR / "sim_common.py").read_text(encoding="utf-8")
    assert "tests/design/_common.py" in text
    assert "default_rng" not in text


def test_f0_10_common_keeps_the_scale_and_seed_the_adrs_were_measured_at() -> None:
    from tests.design._common import SEED, N

    assert N == 1_000_000, "the ADRs say 1,000,000 cases"
    assert SEED == 42, "a different seed invalidates every recorded count"


def test_f0_10_task_log_records_this_task() -> None:
    """RULEBOOK §5: the task log is part of the deliverable, not an afterthought."""
    log = Path(REPO_ROOT / "logs" / "work" / "2026-12-08_P0-8.md")
    assert log.is_file()
    text = log.read_text(encoding="utf-8")
    assert "F0-10" in text
    assert "Session:" in text
