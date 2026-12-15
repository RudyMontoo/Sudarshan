"""DT-7 — CODEOWNERS discovery, parsing, and `owners_for`'s last-match-wins.

Every syntax claim here is checked against docs.github.com, fetched 2026-12-15 with
Rudra's approval (task log §3), not assumed.
"""

from __future__ import annotations

from pathlib import Path

from sudarshan_twin.owners import (
    OwnerRule,
    discover_owner_rules,
    find_codeowners,
    owners_for,
    parse_codeowners,
)


def write(tmp_path: Path, name: str, content: str) -> Path:
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


# ------------------------------------------------------------------ parse_codeowners


def test_dt7_parses_a_simple_codeowners_file() -> None:
    rules = parse_codeowners("*.py @org/py-team\n")
    assert rules == [OwnerRule(path_glob="*.py", owners=("@org/py-team",))]


def test_dt7_multiple_owners_on_one_line() -> None:
    rules = parse_codeowners("/docs/ @alice @bob docs@example.com\n")
    assert rules == [
        OwnerRule(path_glob="/docs/", owners=("@alice", "@bob", "docs@example.com"))
    ]


def test_dt7_comments_and_blank_lines_are_ignored() -> None:
    rules = parse_codeowners("# a comment\n\n   \n*.py @org/py-team\n")
    assert rules == [OwnerRule(path_glob="*.py", owners=("@org/py-team",))]


def test_dt7_an_inline_comment_after_owners_is_stripped() -> None:
    """GitHub's docs name "inline comments after owner specifications" as
    supported."""
    rules = parse_codeowners("*.py @org/py-team # reviewed quarterly\n")
    assert rules == [OwnerRule(path_glob="*.py", owners=("@org/py-team",))]


def test_dt7_a_path_with_no_owner_is_skipped_not_an_error() -> None:
    rules = parse_codeowners("*.py\n*.js @org/js-team\n")
    assert rules == [OwnerRule(path_glob="*.js", owners=("@org/js-team",))]


def test_dt7_a_repeated_pattern_collapses_to_its_last_occurrence() -> None:
    """`owner`'s primary key is `(repo_id, path_glob)`; two rows sharing one glob can
    never both be stored, and the later occurrence is also the semantically correct
    one for last-match-wins."""
    rules = parse_codeowners("*.py @org/a\n*.js @org/js\n*.py @org/b\n")
    assert rules == [
        OwnerRule(path_glob="*.js", owners=("@org/js",)),
        OwnerRule(path_glob="*.py", owners=("@org/b",)),
    ]


# --------------------------------------------------------------- unsupported syntax
# docs.github.com, fetched 2026-12-15: "Using `!` to negate a pattern", "Using `[ ]`
# to define a character range", and "escaping a pattern starting with `#` using `\`"
# are all listed as NOT supported. None of the three get special handling, which is
# what makes them inert: syntactically accepted, never doing what they would in a
# `.gitignore`.


def test_dt7_negation_is_not_supported_and_never_matches() -> None:
    rules = parse_codeowners("!secrets.py @org/team\n")
    assert owners_for(rules, "secrets.py") == []
    assert owners_for(rules, "!secrets.py") == ["@org/team"]  # literal, as written


def test_dt7_character_ranges_are_not_supported_and_never_match() -> None:
    rules = parse_codeowners("[ab]c.txt @org/team\n")
    assert owners_for(rules, "ac.txt") == []
    assert owners_for(rules, "bc.txt") == []
    assert owners_for(rules, "[ab]c.txt") == ["@org/team"]  # literal, as written


def test_dt7_escaping_a_leading_hash_is_not_supported() -> None:
    """A real attempt to escape `#foo` as `\\#foo` does not produce the pattern
    `#foo`; the line is not a comment either (it starts with `\\`, not `#`), so it
    parses as the literal pattern `\\#foo`, which never matches a real path."""
    rules = parse_codeowners(r"\#foo.txt @org/team" + "\n")
    assert owners_for(rules, "#foo.txt") == []
    assert owners_for(rules, "foo.txt") == []
    assert rules == [OwnerRule(path_glob=r"\#foo.txt", owners=("@org/team",))]


# ----------------------------------------------------------------------- owners_for


def test_dt7_last_match_wins() -> None:
    """docs.github.com: "Order is important; the last matching pattern takes the
    most precedence." """
    rules = parse_codeowners("* @org/all\n*.py @org/py-team\n")
    assert owners_for(rules, "app.py") == ["@org/py-team"]
    assert owners_for(rules, "app.js") == ["@org/all"]


def test_dt7_a_catch_all_star_matches_every_path() -> None:
    rules = parse_codeowners("* @org/all\n")
    assert owners_for(rules, "a.py") == ["@org/all"]
    assert owners_for(rules, "a/b/c.py") == ["@org/all"]


def test_dt7_double_star_matches_any_depth_including_zero() -> None:
    rules = parse_codeowners("docs/**/readme.md @org/docs\n")
    assert owners_for(rules, "docs/readme.md") == ["@org/docs"]
    assert owners_for(rules, "docs/a/b/readme.md") == ["@org/docs"]
    assert owners_for(rules, "other/readme.md") == []


def test_dt7_leading_slash_anchors_to_the_root() -> None:
    rules = parse_codeowners("/build.py @org/team\n")
    assert owners_for(rules, "build.py") == ["@org/team"]
    assert owners_for(rules, "src/build.py") == []  # anchored: not at any depth


def test_dt7_without_a_leading_slash_a_pattern_matches_at_any_depth() -> None:
    rules = parse_codeowners("build.py @org/team\n")
    assert owners_for(rules, "build.py") == ["@org/team"]
    assert owners_for(rules, "src/build.py") == ["@org/team"]


def test_dt7_trailing_slash_matches_the_directory_and_everything_under_it() -> None:
    rules = parse_codeowners("/docs/ @org/docs\n")
    assert owners_for(rules, "docs/readme.md") == ["@org/docs"]
    assert owners_for(rules, "docs/a/b.md") == ["@org/docs"]
    assert owners_for(rules, "docs") == []  # the directory entry itself, not a file
    assert owners_for(rules, "mydocs/readme.md") == []  # not a path *segment* match


def test_dt7_no_matching_rule_returns_no_owners() -> None:
    rules = parse_codeowners("*.py @org/py-team\n")
    assert owners_for(rules, "app.js") == []


def test_dt7_an_empty_codeowners_file_returns_no_owners() -> None:
    assert owners_for(parse_codeowners(""), "anything.py") == []


# -------------------------------------------------------------- find_codeowners


def test_dt7_github_wins_over_root_wins_over_docs(tmp_path: Path) -> None:
    """docs.github.com, fetched 2026-12-15: "GitHub will search for them in that
    order and use the first one it finds" — `.github/`, then root, then `docs/`."""
    write(tmp_path, ".github/CODEOWNERS", "* @org/github\n")
    write(tmp_path, "CODEOWNERS", "* @org/root\n")
    write(tmp_path, "docs/CODEOWNERS", "* @org/docs\n")

    found = find_codeowners(tmp_path)
    assert found == tmp_path / ".github" / "CODEOWNERS"


def test_dt7_root_wins_over_docs_when_github_is_absent(tmp_path: Path) -> None:
    write(tmp_path, "CODEOWNERS", "* @org/root\n")
    write(tmp_path, "docs/CODEOWNERS", "* @org/docs\n")

    assert find_codeowners(tmp_path) == tmp_path / "CODEOWNERS"


def test_dt7_docs_is_used_when_nothing_else_is_present(tmp_path: Path) -> None:
    write(tmp_path, "docs/CODEOWNERS", "* @org/docs\n")

    assert find_codeowners(tmp_path) == tmp_path / "docs" / "CODEOWNERS"


def test_dt7_no_codeowners_file_anywhere_is_none(tmp_path: Path) -> None:
    assert find_codeowners(tmp_path) is None


# --------------------------------------------------------- discover_owner_rules


def test_dt7_discover_reads_the_winning_file(tmp_path: Path) -> None:
    write(tmp_path, "CODEOWNERS", "*.py @org/py-team\n")

    rules = discover_owner_rules(tmp_path)
    assert rules == [OwnerRule(path_glob="*.py", owners=("@org/py-team",))]


def test_dt7_no_codeowners_file_yields_no_rules_not_an_error(tmp_path: Path) -> None:
    assert discover_owner_rules(tmp_path) == []


def test_dt7_an_oversized_codeowners_file_is_skipped_not_fatal(tmp_path: Path) -> None:
    write(tmp_path, "CODEOWNERS", "*.py @org/py-team\n")

    rules = discover_owner_rules(tmp_path, max_file_bytes=1)
    assert rules == []
