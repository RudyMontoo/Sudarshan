"""DT-9 — test-command detection: Makefile, pytest signals, npm scripts."""

from __future__ import annotations

from pathlib import Path

from sudarshan_twin.test_command import detect_test_command


def write(tmp_path: Path, name: str, content: str) -> Path:
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


# -------------------------------------------------------------------------- Makefile


def test_dt9_a_makefile_test_target_is_detected(tmp_path: Path) -> None:
    write(tmp_path, "Makefile", "test:\n\tpytest\n")
    assert detect_test_command(tmp_path) == "make test"


def test_dt9_a_test_target_with_prerequisites_is_detected(tmp_path: Path) -> None:
    write(tmp_path, "Makefile", "test: lint unit\n\tpytest\n")
    assert detect_test_command(tmp_path) == "make test"


def test_dt9_a_phony_declaration_is_not_mistaken_for_the_target(
    tmp_path: Path,
) -> None:
    """`.PHONY: test` declares `test` phony; it is not the rule itself."""
    write(tmp_path, "Makefile", ".PHONY: test\nbuild:\n\techo building\n")
    assert detect_test_command(tmp_path) is None


def test_dt9_a_commented_out_test_target_is_not_detected(tmp_path: Path) -> None:
    write(tmp_path, "Makefile", "# test:\n#\tpytest\n")
    assert detect_test_command(tmp_path) is None


def test_dt9_a_target_named_testing_is_not_mistaken_for_test(tmp_path: Path) -> None:
    write(tmp_path, "Makefile", "testing:\n\techo not it\n")
    assert detect_test_command(tmp_path) is None


def test_dt9_a_test_variable_assignment_is_not_mistaken_for_the_target(
    tmp_path: Path,
) -> None:
    write(tmp_path, "Makefile", "test := unit\nbuild:\n\techo building\n")
    assert detect_test_command(tmp_path) is None


def test_dt9_no_makefile_is_not_an_error(tmp_path: Path) -> None:
    assert detect_test_command(tmp_path) is None


def test_dt9_an_oversized_makefile_is_skipped_not_fatal(tmp_path: Path) -> None:
    write(tmp_path, "Makefile", "test:\n\tpytest\n")
    assert detect_test_command(tmp_path, max_file_bytes=1) is None


# -------------------------------------------------------------------------- pytest


def test_dt9_a_pytest_ini_file_is_detected(tmp_path: Path) -> None:
    write(tmp_path, "pytest.ini", "[pytest]\n")
    assert detect_test_command(tmp_path) == "pytest"


def test_dt9_a_pyproject_tool_pytest_table_is_detected(tmp_path: Path) -> None:
    write(tmp_path, "pyproject.toml", "[tool.pytest]\nfoo = 1\n")
    assert detect_test_command(tmp_path) == "pytest"


def test_dt9_a_pyproject_tool_pytest_ini_options_table_is_detected(
    tmp_path: Path,
) -> None:
    """Rudra's addition: both forms land `"pytest"` as a key of `tool`."""
    write(tmp_path, "pyproject.toml", "[tool.pytest.ini_options]\naddopts = '-ra'\n")
    assert detect_test_command(tmp_path) == "pytest"


def test_dt9_a_pyproject_with_no_pytest_table_is_not_detected(tmp_path: Path) -> None:
    write(tmp_path, "pyproject.toml", "[tool.ruff]\nline-length = 88\n")
    assert detect_test_command(tmp_path) is None


def test_dt9_a_malformed_pyproject_toml_is_skipped_not_fatal(tmp_path: Path) -> None:
    write(tmp_path, "pyproject.toml", "this is not [ valid toml\n")
    assert detect_test_command(tmp_path) is None


def test_dt9_an_oversized_pyproject_toml_is_skipped_not_fatal(tmp_path: Path) -> None:
    write(tmp_path, "pyproject.toml", "[tool.pytest]\nfoo = 1\n")
    assert detect_test_command(tmp_path, max_file_bytes=1) is None


# -------------------------------------------------------------------- package.json


def test_dt9_a_package_json_test_script_is_detected(tmp_path: Path) -> None:
    write(tmp_path, "package.json", '{"scripts": {"test": "jest"}}')
    assert detect_test_command(tmp_path) == "npm test"


def test_dt9_npms_default_placeholder_script_is_not_a_real_test_command(
    tmp_path: Path,
) -> None:
    """`npm init`'s own default `scripts.test`, never meant to be run."""
    write(
        tmp_path,
        "package.json",
        '{"scripts": {"test": "echo \\"Error: no test specified\\" && exit 1"}}',
    )
    assert detect_test_command(tmp_path) is None


def test_dt9_a_package_json_with_no_test_script_is_not_detected(
    tmp_path: Path,
) -> None:
    write(tmp_path, "package.json", '{"scripts": {"build": "webpack"}}')
    assert detect_test_command(tmp_path) is None


def test_dt9_a_malformed_package_json_is_skipped_not_fatal(tmp_path: Path) -> None:
    write(tmp_path, "package.json", "{not valid json")
    assert detect_test_command(tmp_path) is None


def test_dt9_an_oversized_package_json_is_skipped_not_fatal(tmp_path: Path) -> None:
    write(tmp_path, "package.json", '{"scripts": {"test": "jest"}}')
    assert detect_test_command(tmp_path, max_file_bytes=1) is None


# -------------------------------------------------------------------------- priority


def test_dt9_makefile_wins_over_pytest_and_package_json(tmp_path: Path) -> None:
    write(tmp_path, "Makefile", "test:\n\ttox\n")
    write(tmp_path, "pytest.ini", "[pytest]\n")
    write(tmp_path, "package.json", '{"scripts": {"test": "jest"}}')
    assert detect_test_command(tmp_path) == "make test"


def test_dt9_pytest_wins_over_package_json(tmp_path: Path) -> None:
    write(tmp_path, "pytest.ini", "[pytest]\n")
    write(tmp_path, "package.json", '{"scripts": {"test": "jest"}}')
    assert detect_test_command(tmp_path) == "pytest"


def test_dt9_nothing_present_detects_nothing(tmp_path: Path) -> None:
    assert detect_test_command(tmp_path) is None


def test_dt9_never_imports_subprocess() -> None:
    """Rudra's instruction: never run the detected command, only record it. If this
    module ever tried to execute what it found, it would need to import something
    like `subprocess` or `os.system` to do it — neither is bound in its namespace."""
    import sudarshan_twin.test_command as module

    assert "subprocess" not in module.__dict__
    assert "system" not in module.__dict__
    assert "popen" not in module.__dict__
