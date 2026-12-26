"""F0-7 — the `.claude/` harness: hooks, agents, skills and rules.

Every test drives the *real* script in `scripts/` as a subprocess with the real
Claude Code hook JSON on stdin, because that is the only thing that proves the hook
works: the script's contract is "read JSON on stdin, exit 2 with a reason on stderr
to block, exit 0 to allow", and nothing in Python can stand in for it.

`CLAUDE_PROJECT_DIR` always points at a `tmp_path`, so the logging hooks never append
to the repo's own `logs/edits.jsonl` while the suite runs.
"""

from __future__ import annotations

import json
import math
import os
import re
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests._support import REPO_ROOT, fake_secret

SCRIPTS = REPO_ROOT / "scripts"
CLAUDE_DIR = REPO_ROOT / ".claude"
SETTINGS = CLAUDE_DIR / "settings.json"

BLOCK_PROTECTED_PATHS = SCRIPTS / "block_protected_paths.sh"
BLOCK_GIT_WRITES = SCRIPTS / "block_git_writes.sh"
LOG_TOOL_USE = SCRIPTS / "log_tool_use.sh"
CHECK_WORKLOG = SCRIPTS / "check_worklog.sh"
SESSION_START = SCRIPTS / "session_start.sh"
FORMAT_FILE = SCRIPTS / "format_file.sh"

SESSION = "11111111-2222-3333-4444-555555555555"

BLOCK = 2
ALLOW = 0


def run_hook(
    script: Path, payload: dict[str, Any], project_dir: Path | None = None
) -> subprocess.CompletedProcess[str]:
    """Run a hook script the way Claude Code does: JSON on stdin, exit code out."""
    env = dict(os.environ)
    env["CLAUDE_PROJECT_DIR"] = str(project_dir if project_dir else REPO_ROOT)
    return subprocess.run(
        [str(script)],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        env=env,
        cwd=REPO_ROOT,
    )


def bash_payload(command: str) -> dict[str, Any]:
    return {
        "session_id": SESSION,
        "tool_name": "Bash",
        "tool_input": {"command": command},
    }


def edit_payload(file_path: str, tool_name: str = "Edit") -> dict[str, Any]:
    return {
        "session_id": SESSION,
        "tool_name": tool_name,
        "tool_input": {"file_path": file_path},
    }


def git_verdict(command: str) -> int:
    return run_hook(BLOCK_GIT_WRITES, bash_payload(command)).returncode


# --------------------------------------------------------------------------------------
# F0-7 bullet 1 — block_protected_paths.sh refuses an edit to .env (exit 2)
# --------------------------------------------------------------------------------------


def test_f0_7_protected_paths_refuses_env() -> None:
    """spec-00 edge case: "an edit to `.env` is refused with exit code 2"."""
    result = run_hook(BLOCK_PROTECTED_PATHS, edit_payload(str(REPO_ROOT / ".env")))
    assert result.returncode == BLOCK
    assert "protected" in result.stderr.lower()


@pytest.mark.parametrize(
    "path",
    [
        ".env.local",
        ".env.production",
        "secrets/github-app.pem",
        "deploy/prod/values.yaml",
    ],
)
def test_f0_7_protected_paths_refuses_every_protected_shape(path: str) -> None:
    result = run_hook(BLOCK_PROTECTED_PATHS, edit_payload(str(REPO_ROOT / path)))
    assert result.returncode == BLOCK, f"{path} must be refused"


@pytest.mark.parametrize("tool_name", ["Edit", "Write"])
def test_f0_7_protected_paths_refuses_for_both_edit_and_write(tool_name: str) -> None:
    """settings.json matches `Edit|Write`, so both tools must hit the same wall."""
    result = run_hook(
        BLOCK_PROTECTED_PATHS, edit_payload(str(REPO_ROOT / ".env"), tool_name)
    )
    assert result.returncode == BLOCK


@pytest.mark.parametrize(
    "path",
    [
        "services/shield/src/sudarshan_shield/app.py",
        "libs/sudarshan_common/src/sudarshan_common/models.py",
        "tests/test_hooks.py",
        "logs/work/2026-12-06_P0-7.md",
        "deploy/prometheus/prometheus.yml",
    ],
)
def test_f0_7_protected_paths_allows_the_go_zone(path: str) -> None:
    """RULEBOOK §3a: code, tests and logs are edited without asking."""
    result = run_hook(BLOCK_PROTECTED_PATHS, edit_payload(str(REPO_ROOT / path)))
    assert result.returncode == ALLOW, f"{path} is in the GO zone: {result.stderr}"


@pytest.mark.parametrize(
    "path",
    [
        "secrets/github-app.pem",
        "./secrets/github-app.pem",
        "deploy/prod/values.yaml",
        "./deploy/prod/values.yaml",
        ".env",
        ".env.local",
    ],
)
def test_f0_7_protected_paths_refuses_relative_paths(path: str) -> None:
    """P-06 / PROP-004: a relative path has no leading component to match `*/secrets/*`.

    Every other protected-path test passes an absolute path, which is what Claude Code
    sends today, so the whole deny list was only ever exercised in its anchored form.
    `secrets/github-app.pem` and `deploy/prod/values.yaml` were allowed through.
    """
    result = run_hook(BLOCK_PROTECTED_PATHS, edit_payload(path))
    assert result.returncode == BLOCK, (
        f"{path} must be refused, got {result.returncode}"
    )
    assert "protected" in result.stderr.lower()


# --------------------------------------------------------------------------------------
# F0-7 bullet 2 — block_git_writes.sh refuses git writes, allows read-only git
# --------------------------------------------------------------------------------------

# RULEBOOK §3c, every command it names, in a form that writes.
RULEBOOK_3C_WRITES = [
    "git add .",
    "git add -A",
    "git commit -m 'x'",
    "git push",
    "git push -u origin task/P0-7-hooks",
    "git merge main",
    "git rebase main",
    "git reset --hard HEAD~1",
    "git tag v1.0.0",
    "git stash",
    "git stash pop",
    "git checkout main",
    "git switch -c task/P0-7-hooks",
    "git restore .",
    "git clean -fd",
    "git cherry-pick abc1234",
    "git revert abc1234",
    "git rm tests/test_hooks.py",
    "git pull",
]


@pytest.mark.parametrize("command", RULEBOOK_3C_WRITES)
def test_f0_7_git_writes_refuses_every_rulebook_3c_command(command: str) -> None:
    """F0-7: `git commit`, `git add`, `git push` and the rest of §3c are exit 2."""
    result = run_hook(BLOCK_GIT_WRITES, bash_payload(command))
    assert result.returncode == BLOCK, f"{command!r} must be blocked"
    assert "BLOCKED" in result.stderr


@pytest.mark.parametrize(
    "command",
    [
        "git -C . push origin main",
        "git -C /home/rudra/dev/sudarshan commit -m x",
        "git -c user.name=x commit -m y",
        "git --git-dir=.git push",
        "git --no-pager commit -m x",
        "cd /tmp && git push",
        "true; git commit -m x",
        "ls | xargs -I{} git add {}",
    ],
)
def test_f0_7_git_writes_refuses_git_dash_c_push_and_other_disguises(
    command: str,
) -> None:
    """spec-00 edge case: `git -C . push origin main` is refused with exit code 2.

    RULEBOOK §3c also forbids working around a block with another form of it, so the
    global-option and compound-command disguises must fall to the same hook.
    """
    result = run_hook(BLOCK_GIT_WRITES, bash_payload(command))
    assert result.returncode == BLOCK, f"{command!r} must be blocked"


@pytest.mark.parametrize(
    "command",
    [
        "git status",
        "git status --porcelain",
        "git diff",
        "git diff --stat",
        "git log --oneline -5",
        "git show HEAD",
        "git blame tests/test_hooks.py",
        "git rev-parse HEAD",
    ],
)
def test_f0_7_git_writes_allows_status_and_diff(command: str) -> None:
    """F0-7: read-only git is allowed (RULEBOOK §3a)."""
    result = run_hook(BLOCK_GIT_WRITES, bash_payload(command))
    assert result.returncode == ALLOW, f"{command!r} is read-only: {result.stderr}"


@pytest.mark.parametrize(
    "command",
    [
        # The command that started this task.
        "git branch --show-current",
        "git branch",
        "git branch -a",
        "git branch -av",
        "git branch --list",
        "git branch -r --format='%(refname:short)'",
        "git branch -r --format=%(refname:short)",
        "git branch --merged=main",
        "git tag",
        "git tag -l",
        "git tag -n5",
        "git tag --points-at=HEAD",
        "git stash list",
        "git stash show",
        "git worktree list",
        "git submodule status",
        "git submodule summary",
    ],
)
def test_f0_7_git_writes_allows_read_only_mixed_subcommands(command: str) -> None:
    """`branch`, `tag`, `stash`, `worktree` and `submodule` read, not only write.

    None of these touches history, the index or the working tree, so §3c does not
    reach them and §3a allows them.
    """
    result = run_hook(BLOCK_GIT_WRITES, bash_payload(command))
    assert result.returncode == ALLOW, f"{command!r} is read-only: {result.stderr}"


@pytest.mark.parametrize(
    "command",
    [
        # branch: a positional means create or rename.
        "git branch task/P0-7-hooks",
        "git branch -d task/P0-7-hooks",
        "git branch -D task/P0-7-hooks",
        "git branch --delete task/P0-7-hooks",
        "git branch -m old new",
        "git branch -M old new",
        "git branch -c old new",
        "git branch --copy old new",
        "git branch -u origin/main",
        "git branch --set-upstream-to=origin/main",
        "git branch --unset-upstream",
        "git branch --edit-description",
        "git branch --track feature origin/main",
        # tag
        "git tag v1.0.0",
        "git tag -a v1.0.0 -m 'release'",
        "git tag -d v1.0.0",
        "git tag -f v1.0.0",
        # stash: bare `git stash` is `git stash push`.
        "git stash",
        "git stash push",
        "git stash pop",
        "git stash apply",
        "git stash drop",
        "git stash clear",
        "git stash branch tmp",
        # worktree / submodule
        "git worktree add ../wt main",
        "git worktree remove ../wt",
        "git worktree prune",
        "git submodule update --init",
        "git submodule add https://example.invalid/x vendor/x",
        # Combined short flags must not smuggle a write letter through.
        "git branch -ad task/P0-7-hooks",
    ],
)
def test_f0_7_git_writes_still_refuses_mixed_subcommand_writes(command: str) -> None:
    """Default-deny: anything not on the read-only allowlist is still exit 2."""
    result = run_hook(BLOCK_GIT_WRITES, bash_payload(command))
    assert result.returncode == BLOCK, f"{command!r} must be blocked"


@pytest.mark.parametrize("command", ["git fetch", "git fetch --all", "git pull --ff"])
def test_f0_7_git_writes_refuses_network_git(command: str) -> None:
    """RULEBOOK §3b: anything that calls the internet is ASK FIRST, not automatic."""
    assert git_verdict(command) == BLOCK


@pytest.mark.parametrize(
    "command",
    [
        "echo 'git commit -m x'",
        "grep -rn 'git push' docs/",
        "uv run pytest tests/test_hooks.py -q",
        "make check",
    ],
)
def test_f0_7_git_writes_does_not_block_mentions_of_git(command: str) -> None:
    """A quoted string is data, not a command: the hook must not fire on prose."""
    result = run_hook(BLOCK_GIT_WRITES, bash_payload(command))
    assert result.returncode == ALLOW, f"{command!r} runs no git: {result.stderr}"


def test_f0_7_git_writes_allows_a_non_bash_payload() -> None:
    """No `command` field (the hook also sees malformed input) must not block."""
    assert run_hook(BLOCK_GIT_WRITES, {"tool_name": "Bash"}).returncode == ALLOW


def test_f0_7_git_writes_names_the_rulebook_and_handoff_in_its_reason() -> None:
    """The block is only useful if it tells Claude what to do instead."""
    stderr = run_hook(BLOCK_GIT_WRITES, bash_payload("git commit -m x")).stderr
    assert "RULEBOOK.md" in stderr
    assert "handoff" in stderr.lower()


# --------------------------------------------------------------------------------------
# F0-7 bullet 3 — log_tool_use.sh appends to logs/edits.jsonl and logs/commands.jsonl
# --------------------------------------------------------------------------------------


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def test_f0_7_log_tool_use_appends_edits_jsonl(tmp_path: Path) -> None:
    edited = tmp_path / "services" / "shield" / "app.py"
    result = run_hook(LOG_TOOL_USE, edit_payload(str(edited)), project_dir=tmp_path)
    assert result.returncode == ALLOW

    records = read_jsonl(tmp_path / "logs" / "edits.jsonl")
    assert len(records) == 1
    assert records[0]["tool"] == "Edit"
    assert records[0]["session"] == SESSION
    # Relative to the project dir, so the journal survives the repo moving (PROP-003).
    assert records[0]["file"] == "services/shield/app.py"
    assert records[0]["ts"]


def test_f0_7_log_tool_use_appends_commands_jsonl(tmp_path: Path) -> None:
    result = run_hook(
        LOG_TOOL_USE, bash_payload("uv run pytest -q"), project_dir=tmp_path
    )
    assert result.returncode == ALLOW

    records = read_jsonl(tmp_path / "logs" / "commands.jsonl")
    assert len(records) == 1
    assert records[0]["tool"] == "Bash"
    assert records[0]["command"] == "uv run pytest -q"
    assert records[0]["session"] == SESSION
    assert not (tmp_path / "logs" / "edits.jsonl").exists()


def test_f0_7_log_tool_use_appends_rather_than_truncates(tmp_path: Path) -> None:
    """ "Appends" is the whole point: the journal is an audit trail (RULEBOOK §5)."""
    for n in range(3):
        run_hook(LOG_TOOL_USE, bash_payload(f"echo {n}"), project_dir=tmp_path)
    assert len(read_jsonl(tmp_path / "logs" / "commands.jsonl")) == 3


def test_f0_7_log_tool_use_never_blocks(tmp_path: Path) -> None:
    """A PostToolUse journal must not be able to fail a tool call."""
    result = run_hook(LOG_TOOL_USE, {"nonsense": True}, project_dir=tmp_path)
    assert result.returncode == ALLOW


# --------------------------------------------------------------------------------------
# Secret masking in the command journal (RULEBOOK §3c: never print a secret)
#
# P1-1 ran `SUDARSHAN_S3_ACCESS_KEY=… SUDARSHAN_S3_SECRET_KEY=… make test-integration`,
# and the hook wrote it verbatim into `logs/commands.jsonl` — a *committed* file, which
# is where Gitleaks found it. The journal is written unattended, so the masking has to
# live in the hook rather than in a reviewer's attention.
# --------------------------------------------------------------------------------------


def logged_command(command: str, tmp_path: Path) -> str:
    """Run the real hook and return the command as it was written to the journal."""
    result = run_hook(LOG_TOOL_USE, bash_payload(command), project_dir=tmp_path)
    assert result.returncode == ALLOW
    records = read_jsonl(tmp_path / "logs" / "commands.jsonl")
    assert len(records) == 1
    return str(records[0]["command"])


def test_the_p1_1_leak_is_masked(tmp_path: Path) -> None:
    """The shape of the command that caused the incident, as the regression case.

    Two inline assignments ahead of the command is what leaked. The values are built
    here rather than quoted: writing the real ones back into a test file recreates the
    finding in a new place, which is how GitGuardian came back a second time.
    """
    access, secret = fake_secret("access-key"), fake_secret("secret-key")
    logged = logged_command(
        f"SUDARSHAN_S3_ACCESS_KEY={access} "
        f"SUDARSHAN_S3_SECRET_KEY={secret} make test-integration",
        tmp_path,
    )
    assert access not in logged
    assert secret not in logged
    assert logged == (
        "SUDARSHAN_S3_ACCESS_KEY=*** SUDARSHAN_S3_SECRET_KEY=*** make test-integration"
    )


@pytest.mark.parametrize(
    "name",
    [
        "SUDARSHAN_S3_SECRET_KEY",
        "SUDARSHAN_GITHUB_TOKEN",
        "ANTHROPIC_API_KEY",
        "POSTGRES_PASSWORD",
        "GRAFANA_ADMIN_PASSWORD",
        "AWS_SECRET_ACCESS_KEY",
        "REDIS_AUTH_TOKEN",
        "LANGFUSE_ENCRYPTION_KEY",
    ],
)
def test_every_secretish_variable_name_is_masked(name: str, tmp_path: Path) -> None:
    """KEY, SECRET, TOKEN, PASSWORD — anywhere in the name, not just as a suffix."""
    value = fake_secret("assignment")
    logged = logged_command(f"{name}={value} make something", tmp_path)
    assert logged == f"{name}=*** make something"
    assert value not in logged


@pytest.mark.parametrize("name", ["token", "Secret_Key", "api_KEY", "myPassword"])
def test_the_name_match_is_case_insensitive(name: str, tmp_path: Path) -> None:
    """Shell vars are conventionally upper case; command flags are not."""
    value = fake_secret("case")
    assert value not in logged_command(f"{name}={value} ./run", tmp_path)


def test_a_quoted_value_is_masked_including_its_spaces(tmp_path: Path) -> None:
    """`\\S*` would stop at the first space and leave the rest of the value behind."""
    value = fake_secret("quoted")
    quoted = '"' + value + ' and more"'
    logged = logged_command("TOKEN=" + quoted + " ./run", tmp_path)
    assert value not in logged
    assert logged == "TOKEN=*** ./run"


def test_a_single_quoted_value_is_masked(tmp_path: Path) -> None:
    value = fake_secret("single-quoted")
    quoted = "'" + value + " and more'"
    logged = logged_command("PASSWORD=" + quoted + " ./run", tmp_path)
    assert value not in logged
    assert logged == "PASSWORD=*** ./run"


def uri_carrying(*, scheme: str, user: str, password: str, host: str) -> str:
    """`scheme://user:password@host`, built at run time.

    Never written as a literal, for the same reason `fake_secret` exists: the *shape*
    is what a scanner matches, so an f-string spelling `postgresql://u:{pw}@h` in this
    file would plant the finding it is testing for. Every part arrives as an argument,
    so the source carries only placeholders.
    """
    return f"{scheme}://{user}:{password}@{host}"


def test_p1_9d_a_password_inside_a_uri_is_masked(tmp_path: Path) -> None:
    """GitGuardian found three "Generic Password" incidents in `logs/commands.jsonl`
    itself: a DSN on a command line is a credential in the position every scanner looks
    at, and name matching cannot catch it because there is no `NAME=` to match."""
    password = fake_secret("dsn-password")
    dsn = uri_carrying(
        scheme="postgresql",
        user="sudarshan",
        password=password,
        host="postgres:5432/db",
    )

    logged = logged_command(f"psql {dsn} -c 'select 1'", tmp_path)

    assert password not in logged
    assert logged == "psql postgresql://sudarshan:***@postgres:5432/db -c 'select 1'"


def test_p1_9d_a_token_in_a_clone_url_is_masked(tmp_path: Path) -> None:
    """`clone.py`'s authenticated remote. `x-access-token` is the user, the token is the
    password, and no variable name appears anywhere on the line."""
    token = fake_secret("clone-token")
    url = uri_carrying(
        scheme="https", user="x-access-token", password=token, host="github.com/o/r.git"
    )

    logged = logged_command(f"git clone {url} /tmp/r", tmp_path)

    assert token not in logged
    assert logged == "git clone https://x-access-token:***@github.com/o/r.git /tmp/r"


def test_p1_9d_the_user_name_and_host_survive_the_uri_masking(tmp_path: Path) -> None:
    """Only the password goes. The user is routinely a public default (`db.py`'s
    `DEFAULT_POSTGRES_USER`) and the host is the whole point of the journal line."""
    logged = logged_command(
        uri_carrying(
            scheme="postgresql",
            user="sudarshan",
            password=fake_secret("survives"),
            host="postgres:5432/sudarshan",
        ),
        tmp_path,
    )

    assert logged.startswith("postgresql://sudarshan:***@postgres:5432/sudarshan")


@pytest.mark.parametrize(
    "command",
    [
        "git clone https://github.com/pallets/markupsafe /tmp/r",
        "curl -s http://localhost:8002/healthz",
        "uv run python -c 'import sudarshan_common'",
        "psql postgresql://sudarshan@postgres:5432/sudarshan -c 'select 1'",
    ],
)
def test_p1_9d_a_uri_without_a_password_is_left_alone(
    command: str, tmp_path: Path
) -> None:
    """No `user:password@`, nothing to mask — including the password-free DSN, whose
    missing password is exactly what `test_dt11_a_dsn_without_a_password_…` is about."""
    assert logged_command(command, tmp_path) == command


def test_several_assignments_in_one_command_are_all_masked(tmp_path: Path) -> None:
    values = [fake_secret(f"multi-{n}") for n in range(3)]
    logged = logged_command(
        f"A_KEY={values[0]} B_TOKEN={values[1]} C_SECRET={values[2]} ./run", tmp_path
    )
    assert logged == "A_KEY=*** B_TOKEN=*** C_SECRET=*** ./run"
    for value in values:
        assert value not in logged


def test_a_value_longer_than_the_truncation_limit_is_still_masked(
    tmp_path: Path,
) -> None:
    """Masking runs before `[:2000]`, so a huge value cannot ride into the file."""
    logged = logged_command("SECRET_KEY=" + "a" * 4000 + " ./run", tmp_path)
    assert "aaaa" not in logged
    assert logged.startswith("SECRET_KEY=***")


@pytest.mark.parametrize(
    "command",
    [
        "SUDARSHAN_BROKERS=localhost:19092 uv run pytest -q",
        "SUDARSHAN_TRACING=off make check",
        "SUDARSHAN_POLL_SECONDS_OSV=30 make run",
        "SUDARSHAN_S3_ENDPOINT=http://localhost:9000 make test-integration",
        "SUDARSHAN_SOURCES=osv,ghsa make run",
        "POSTGRES_USER=sudarshan psql -c 'select 1'",
    ],
)
def test_ordinary_configuration_is_left_readable(command: str, tmp_path: Path) -> None:
    """Over-masking would gut the journal's purpose: it has to say what ran.

    None of these names mention KEY, SECRET, TOKEN or PASSWORD, so none are touched —
    including `SUDARSHAN_S3_ENDPOINT`, which sits right next to the two that are.
    """
    assert logged_command(command, tmp_path) == command


def test_the_rest_of_the_command_survives_masking(tmp_path: Path) -> None:
    """An audit trail with the command mangled is no better than no audit trail."""
    token = fake_secret("github-token")
    logged = logged_command(
        f"GITHUB_TOKEN={token} gh run list --limit 8 --json conclusion | head -3",
        tmp_path,
    )
    assert (
        logged == "GITHUB_TOKEN=*** gh run list --limit 8 --json conclusion | head -3"
    )
    assert token not in logged


@pytest.mark.parametrize(
    ("template", "expected"),
    [
        ("--password <value> ./run", "--password *** ./run"),
        ("--token=<value> ./run", "--token=*** ./run"),
        ("--secret-key <value> ./run", "--secret-key *** ./run"),
        ("--secret-key=<value> ./run", "--secret-key=*** ./run"),
        ("--api-token <value> curl https://x", "--api-token *** curl https://x"),
        ("./run --password <value>", "./run --password ***"),
        ("--password <quoted> ./run", "--password *** ./run"),
        ("--password <single-quoted> ./run", "--password *** ./run"),
    ],
)
def test_flag_style_secrets_are_masked(
    template: str, expected: str, tmp_path: Path
) -> None:
    """`--password <value>` is as common as `PASSWORD=<value>`, and as committable.

    Both the `=` form and the space-separated form, with hyphens in the flag name, which
    the shell-variable charset does not allow. The value is built at run time
    (`fake_secret`) so this file holds no credential-shaped literal of its own.
    """
    value = fake_secret("flag")
    command = (
        template.replace("<quoted>", '"' + value + ' and more"')
        .replace("<single-quoted>", "'" + value + " and more'")
        .replace("<value>", value)
    )
    logged = logged_command(command, tmp_path)
    assert logged == expected
    assert value not in logged


def test_a_flag_with_no_value_does_not_swallow_the_next_flag(tmp_path: Path) -> None:
    """`--token --verbose`: the value is absent, so there is nothing to mask.

    Without the negative lookahead this masks `--verbose`, which is both wrong and the
    kind of wrong that quietly destroys the audit trail.
    """
    assert logged_command("--token --verbose ./run", tmp_path) == (
        "--token --verbose ./run"
    )


@pytest.mark.parametrize(
    "command",
    [
        "gh run list --limit 8 --json conclusion",
        "docker compose --profile tracing up -d",
        "uv run pytest -m integration -v",
        "psql --username sudarshan --dbname sudarshan",
        "curl --silent http://localhost:9000/health",
    ],
)
def test_ordinary_flags_are_left_alone(command: str, tmp_path: Path) -> None:
    """No KEY/SECRET/TOKEN/PASSWORD in the flag name, so nothing is touched."""
    assert logged_command(command, tmp_path) == command


def test_a_short_flag_is_deliberately_not_masked(tmp_path: Path) -> None:
    """`-p` is a port as often as a password; guessing would gut the journal.

    Documented in `scripts/log_tool_use.sh` as a known limit, not an oversight.
    """
    assert logged_command("psql -p 5432", tmp_path) == "psql -p 5432"


def test_a_bare_secret_argument_is_a_known_gap(tmp_path: Path) -> None:
    """The limit worth being explicit about: masking needs a *name* to match on.

    `grep "thevalue"` cannot be masked without knowing the value, which the hook does
    not. This is how the P1-1 literal got re-logged twice while being hunted, and why
    the committed journals are also scanned (see the guard below).
    """
    assert logged_command('grep -rn "somevalue" logs/', tmp_path) == (
        'grep -rn "somevalue" logs/'
    )


# --------------------------------------------------------------------------------------
# PROP-017 — the Python/JSON/YAML shapes `uv run python -c "…"` puts on a command line
#
# `logs/commands.jsonl` line 1781 carried a value Gitleaks flagged as `generic-api-key`:
# a dict entry inside a `uv run python -c "…"` snippet, whose key string ended in the
# letters `api` and whose value was a 36-char high-entropy identifier. Every shape the
# hook masked until then was a *shell* shape, and the hook's keyword list was narrower
# than the one the scan that gates the push actually uses.
# --------------------------------------------------------------------------------------


def identifier(label: str) -> str:
    """A 36-char opaque identifier, built at run time, in the shape that leaked.

    Same reason as `fake_secret`: a UUID-shaped literal next to a key named `…api` is
    precisely the finding under test, so the source file must not contain one.
    """
    digest = fake_secret(f"identifier-{label}")
    return "-".join(
        [
            digest[:8],
            digest[8:12],
            digest[12:16],
            digest[16:20],
            digest[20:24] + "abcdef",
        ]
    )


def test_f0_7_a_quoted_colon_assignment_is_masked(tmp_path: Path) -> None:
    """The PROP-017 regression case: `'<name ending in a keyword>': '<value>'`.

    The key name survives — the journal still says which repo was being queried — and
    only the value goes.
    """
    value = identifier("dict-entry")
    logged = logged_command(
        "uv run python -c \"\nrepo_ids = {\n  'fastapi': '" + value + "',\n}\n\"",
        tmp_path,
    )
    assert value not in logged
    assert "'fastapi': ***," in logged


@pytest.mark.parametrize(
    ("template", "expected"),
    [
        ('API_KEY = "<value>"', "API_KEY = ***"),
        ("API_KEY = <value>", "API_KEY = ***"),
        ('"api_key": "<value>"', '"api_key": ***'),
        ("api_key: <value>", "api_key: ***"),
        ("'secret': '<value>'", "'secret': ***"),
        ("ANTHROPIC_API_KEY  =  <value>", "ANTHROPIC_API_KEY  =  ***"),
    ],
)
def test_f0_7_a_spaced_or_colon_assignment_is_masked(
    template: str, expected: str, tmp_path: Path
) -> None:
    """Python, JSON and YAML all separate a name from its value differently from sh.

    The old rule needed `=` touching an unquoted name, so every one of these leaked.
    """
    value = fake_secret("separator")
    logged = logged_command(template.replace("<value>", value), tmp_path)
    assert value not in logged
    assert logged == expected


@pytest.mark.parametrize(
    "name",
    ["access", "api", "auth", "credential", "creds", "passwd", "secret", "token"],
)
@pytest.mark.parametrize("separator", ["=", " = ", ": "])
def test_f0_7_the_gate_s_keyword_vocabulary_is_masked(
    name: str, separator: str, tmp_path: Path
) -> None:
    """Every keyword Gitleaks' `generic-api-key` rule looks for, in every separator.

    Read from the rule itself on 2026-12-18 (`logs/work/2026-12-18_CHORE-log-masking.md`
    §3): a name the gate treats as secret-ish and the hook does not is a leak waiting
    for the right punctuation.
    """
    value = fake_secret("vocabulary")
    logged = logged_command(f"MY_{name}_VALUE{separator}{value} ./run", tmp_path)
    assert value not in logged


def test_f0_7_author_is_not_masked(tmp_path: Path) -> None:
    """`auth` is a keyword; `author` is not (PROP-017 amendment 1).

    Requiring a non-letter after `auth` keeps `git log --author=<name>` readable, which
    is a journal line that answers "who asked for this", while `auth`, `auth_token` and
    `authorization` still mask.
    """
    assert logged_command("git log --author=Rudra --oneline -5", tmp_path) == (
        "git log --author=Rudra --oneline -5"
    )


@pytest.mark.parametrize("name", ["auth", "auth_value", "authorization", "AUTH-HEADER"])
def test_f0_7_the_auth_keyword_still_masks(name: str, tmp_path: Path) -> None:
    """The other half of amendment 1: the exception is `author`, not `auth`."""
    value = fake_secret("auth-name")
    assert value not in logged_command(f"{name}={value} ./run", tmp_path)


@pytest.mark.parametrize(
    "command",
    [
        "curl -s https://api.github.com/repos/psf/requests",
        "pg_isready -h localhost:5432",
        "gh api /rate_limit --jq .rate",
        "uv run python -c 'from sudarshan_common.db import connect'",
        "git log --author=Rudra --format=%H",
    ],
)
def test_f0_7_hosts_ports_and_paths_survive_the_new_separators(
    command: str, tmp_path: Path
) -> None:
    """A colon is a separator in YAML and a port in a URL; over-masking gutted nothing
    before PROP-017 and must not start now (RULEBOOK §5: the journal says what ran)."""
    assert logged_command(command, tmp_path) == command


def test_f0_7_a_colon_rule_does_not_eat_a_uri_host(tmp_path: Path) -> None:
    """`x-access-token:<token>@github.com/o/r.git` is both shapes at once.

    `x-access-token` matches the widened name vocabulary and is followed by a colon, so
    a careless colon rule masks the value *and* the host and path behind it. The bare
    value stops at `@`, leaving the URI rule's output intact.
    """
    token = fake_secret("clone-token-prop-017")
    url = uri_carrying(
        scheme="https", user="x-access-token", password=token, host="github.com/o/r.git"
    )
    logged = logged_command(f"git clone {url} /tmp/r", tmp_path)
    assert token not in logged
    assert logged == "git clone https://x-access-token:***@github.com/o/r.git /tmp/r"


def test_masking_does_not_touch_the_edits_journal(tmp_path: Path) -> None:
    """Edits record a path, not a command; the masking must not corrupt one."""
    edited = tmp_path / "services" / "shield" / "secret_keys.py"
    run_hook(LOG_TOOL_USE, edit_payload(str(edited)), project_dir=tmp_path)
    records = read_jsonl(tmp_path / "logs" / "edits.jsonl")
    assert records[0]["file"] == "services/shield/secret_keys.py"


# Gitleaks' own `generic-api-key` rule, read from
# https://raw.githubusercontent.com/gitleaks/gitleaks/master/config/gitleaks.toml on
# 2026-12-18 (release v8.30.1) and transcribed here, minus the trailing boundary group
# so the value can be inspected on its own. The gate decides what counts as a leak, so
# the journal guard asks the gate's question, not the hook's.
GITLEAKS_GENERIC_API_KEY = re.compile(
    r"(?i)[\w.-]{0,50}?"
    r"(?:access|auth|(?-i:[Aa]pi|API)|credential|creds|key|passw(?:or)?d|secret|token)"
    r"(?:[ \t\w.-]{0,20})[\s'\"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'\"\s=]{0,5}"
    r"([\w.=-]{10,150}|[a-z0-9][a-z0-9+/]{11,}={0,3})"
)
GITLEAKS_ENTROPY_FLOOR = 3.5
# An all-caps identifier is a *name*, not a credential: `SECRET_KEY_ENV_VAR =
# "SUDARSHAN_S3_SECRET_KEY"` is the entropy-3.59 `generic-api-key` hit P1-1 took, and
# three of those lines are already committed (`commands.jsonl` 464, 467, 506). Skipping
# the shape rather than the line numbers keeps the guard honest about new lines while
# accepting that a credential spelled in upper snake case would slip past *this test* —
# the hook still masks it by name, which is the actual control.
ENV_VAR_NAME = re.compile(r"^[A-Z][A-Z0-9_]*$")


def shannon_entropy(value: str) -> float:
    """Gitleaks' entropy measure: Shannon entropy over the matched value, base 2."""
    counts = Counter(value)
    length = len(value)
    return -sum(
        (count / length) * math.log2(count / length) for count in counts.values()
    )


def test_the_repos_own_command_journal_carries_no_unmasked_secret() -> None:
    """The committed journals, checked with the gate's own rule (PROP-017 amendment 3).

    This is the test that would have caught the P1-1 leak at `make check` time, and the
    one that would have caught `commands.jsonl` line 1781 before the push instead of
    after it: it now asks what Gitleaks asks — keyword, separator, 10–150 word
    characters, entropy over 3.5 — rather than only the shapes the hook happens to mask.

    The failure message carries the line number, the keyword context and the value's
    *length* only. A guard that prints the secret it found hands the next reader a copy
    of it, and the assertion text lands in CI logs.
    """
    for name in ("commands.jsonl", "edits.jsonl"):
        path = REPO_ROOT / "logs" / name
        if not path.exists():
            continue
        offenders: list[str] = []
        for number, line in enumerate(
            path.read_text(encoding="utf-8").splitlines(), start=1
        ):
            for match in GITLEAKS_GENERIC_API_KEY.finditer(line):
                value = match.group(1)
                if value.strip("*") == "" or ENV_VAR_NAME.match(value):
                    continue
                if shannon_entropy(value) < GITLEAKS_ENTROPY_FLOOR:
                    continue
                context = match.group(0)[: match.start(1) - match.start(0)]
                offenders.append(
                    f"line {number}: after {context[-24:]!r} "
                    f"a {len(value)}-char value (not shown)"
                )
        assert not offenders, (
            f"logs/{name} would fail Gitleaks' generic-api-key rule: {offenders[:3]}"
        )


# --------------------------------------------------------------------------------------
# F0-7 bullet 4 — session_start.sh prints the session id at session start
# --------------------------------------------------------------------------------------


def test_f0_7_session_start_prints_session_id(tmp_path: Path) -> None:
    result = run_hook(
        SESSION_START,
        {"session_id": SESSION, "source": "startup"},
        project_dir=tmp_path,
    )
    assert result.returncode == ALLOW
    assert SESSION in result.stdout
    # The exact line the task log must carry (RULEBOOK §5, check_worklog.sh's key).
    assert f"Session: {SESSION}" in result.stdout


def test_f0_7_session_start_points_at_the_rulebook_and_the_git_rule() -> None:
    result = run_hook(SESSION_START, {"session_id": SESSION, "source": "startup"})
    assert "docs/RULEBOOK.md" in result.stdout
    assert "git write" in result.stdout


def test_f0_7_session_start_surfaces_recent_tasks_and_open_proposals() -> None:
    """Run against the real repo: the context it injects must be the real context."""
    result = run_hook(SESSION_START, {"session_id": SESSION, "source": "startup"})
    assert "Last finished tasks:" in result.stdout
    # The hook shows the 5 newest CHANGELOG entries; which task id that is shifts every
    # time a task finishes, so this names whichever one is currently 5th from the top
    # rather than a task that will eventually scroll out of the window.
    # Was `P1-3` until P1-7b, then `P1-8` until CHORE-syft-bump pushed it out, then
    # `P1-10` until PROP-015's own CHANGELOG line pushed it out in turn, then `P1-9d`
    # until PROP-016-measure's own CHANGELOG line pushed it out in turn, then
    # "2218 pairs" until PROP-016-decide's own CHANGELOG line pushed it out in turn.
    # Then "P1-11 (closed PARTIAL)" until P2-6's own CHANGELOG line pushed it out.
    # Then "Read-only Phase 1 gate verification" until P2-2's first batch pushed it out.
    # Then "Closed both UNKNOWNs" until FIX-dt5-new-calls pushed it out.
    # Then "Marked the Phase 1 gate PASSED" until PROP-025 pushed it out.
    # Then "Drafted the four Phase 2 blockers" until P2-2's second batch pushed it out.
    # Then "Shield library for untrusted text" until P2-1 pushed it out.
    # Then "First 6 golden cases" until the P2-2 review pushed it out.
    # Then "the twin does not follow the object" until P2-2's third batch pushed it out.
    # Then "8 more golden cases" until P2-2's fourth batch pushed it out.
    # Then "MLflow now keeps runs in Postgres" until P2-2's fifth batch pushed it out.
    # Then "All 14 golden cases are approved" until FIX-dt5-dynamic-import did.
    # Then "The twin sent its GitHub token" until P2-3's first part pushed it out.
    # Then "a flaw behind one option" until P2-3's second part pushed it out.
    # Then "the first two low-severity flaws" until P2-4's first part pushed it out.
    # Then "flaws with no fixed version" until P2-4's part 2a pushed it out.
    # A phrase, not a bare task id: "P1-GATE-CHECK" heads three entries in this window,
    # so the id could not tell "the 5th entry is shown" from "one of them is".
    assert "The twin now finds calls on a package" in result.stdout
    assert "Open proposals waiting for Rudra:" in result.stdout
    # An *open* proposal, because that is what this half of the hook promises. The id
    # here was `PROP-003` until P1-6, which only ever passed because a CHANGELOG entry
    # still inside the 5-row window mentioned it in prose — PROP-003 has been `done`
    # since P1-2 and the hook has not listed it since. Asserting an id with an open
    # status tests the section instead of the window above it.
    assert "PROP-006" in result.stdout


# --------------------------------------------------------------------------------------
# F0-7 bullet 5 — check_worklog.sh blocks Stop when code changed and no task log
#                 has `Session: <id>`
# --------------------------------------------------------------------------------------


def seed_edits(project_dir: Path, *files: str, session: str = SESSION) -> None:
    logs = project_dir / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    with (logs / "edits.jsonl").open("a") as handle:
        for file in files:
            handle.write(
                json.dumps({"session": session, "tool": "Edit", "file": file}) + "\n"
            )


def stop_payload(stop_hook_active: bool = False) -> dict[str, Any]:
    return {"session_id": SESSION, "stop_hook_active": stop_hook_active}


def test_f0_7_check_worklog_blocks_without_task_log(tmp_path: Path) -> None:
    seed_edits(tmp_path, "services/shield/app.py")
    (tmp_path / "logs" / "work").mkdir(parents=True, exist_ok=True)

    result = run_hook(CHECK_WORKLOG, stop_payload(), project_dir=tmp_path)
    assert result.returncode == BLOCK
    assert "services/shield/app.py" in result.stderr
    assert f"Session: {SESSION}" in result.stderr


def test_f0_7_check_worklog_allows_with_matching_session(tmp_path: Path) -> None:
    seed_edits(tmp_path, "services/shield/app.py")
    work = tmp_path / "logs" / "work"
    work.mkdir(parents=True, exist_ok=True)
    (work / "2026-12-06_P0-7.md").write_text(f"# P0-7\n\nSession: {SESSION}\n")

    result = run_hook(CHECK_WORKLOG, stop_payload(), project_dir=tmp_path)
    assert result.returncode == ALLOW, result.stderr


def test_f0_7_check_worklog_blocks_when_only_another_session_is_logged(
    tmp_path: Path,
) -> None:
    """Another session's log is not this session's trail."""
    seed_edits(tmp_path, "services/shield/app.py")
    work = tmp_path / "logs" / "work"
    work.mkdir(parents=True, exist_ok=True)
    (work / "2026-12-05_P0-6.md").write_text(
        "Session: 99999999-0000-0000-0000-000000000000\n"
    )

    assert (
        run_hook(CHECK_WORKLOG, stop_payload(), project_dir=tmp_path).returncode
        == BLOCK
    )


def test_f0_7_check_worklog_ignores_logs_only_changes(tmp_path: Path) -> None:
    """Writing only logs/ is not "code changed" — no log is demanded for it."""
    seed_edits(tmp_path, "logs/CHANGELOG.md", "logs/PROPOSALS.md")
    result = run_hook(CHECK_WORKLOG, stop_payload(), project_dir=tmp_path)
    assert result.returncode == ALLOW, result.stderr


def test_f0_7_check_worklog_does_not_loop_when_stop_hook_active(tmp_path: Path) -> None:
    seed_edits(tmp_path, "services/shield/app.py")
    result = run_hook(
        CHECK_WORKLOG, stop_payload(stop_hook_active=True), project_dir=tmp_path
    )
    assert result.returncode == ALLOW, result.stderr


def test_f0_7_check_worklog_allows_a_session_that_changed_nothing(
    tmp_path: Path,
) -> None:
    (tmp_path / "logs").mkdir(parents=True, exist_ok=True)
    assert (
        run_hook(CHECK_WORKLOG, stop_payload(), project_dir=tmp_path).returncode
        == ALLOW
    )


# --------------------------------------------------------------------------------------
# F0-7 bullet 6 — the Stop hook runs `make check`
# --------------------------------------------------------------------------------------


def settings() -> dict[str, Any]:
    with SETTINGS.open("r", encoding="utf-8") as handle:
        loaded: Any = json.load(handle)
    assert isinstance(loaded, dict), "settings.json must be a JSON object"
    return dict(loaded)


def hook_commands(event: str) -> list[str]:
    """Every shell command `settings.json` wires to a hook event."""
    found: list[str] = []
    for matcher in settings().get("hooks", {}).get(event, []):
        for hook in matcher.get("hooks", []):
            if hook.get("type") == "command":
                found.append(str(hook.get("command", "")))
    return found


def test_f0_7_stop_hook_runs_make_check() -> None:
    commands = hook_commands("Stop")
    assert any("make check" in c for c in commands), commands


def test_f0_7_stop_hook_make_check_failure_blocks_the_stop() -> None:
    """A gate that cannot fail is not a gate: it must exit 2, not swallow the error."""
    make_check = next(c for c in hook_commands("Stop") if "make check" in c)
    assert "exit 2" in make_check, make_check


def test_f0_7_stop_hook_runs_check_worklog() -> None:
    assert any("check_worklog.sh" in c for c in hook_commands("Stop"))


# --------------------------------------------------------------------------------------
# F0-7 — "the `.claude/` setup from this kit works": nothing silently unwired
# --------------------------------------------------------------------------------------

EXPECTED_WIRING: dict[str, tuple[str, ...]] = {
    "PreToolUse": ("block_protected_paths.sh", "block_git_writes.sh"),
    "PostToolUse": ("log_tool_use.sh", "format_file.sh"),
    "Stop": ("check_worklog.sh",),
    "SessionStart": ("session_start.sh",),
}


@pytest.mark.parametrize(
    ("event", "script"),
    [
        (event, script)
        for event, scripts in EXPECTED_WIRING.items()
        for script in scripts
    ],
)
def test_f0_7_every_hook_script_is_wired(event: str, script: str) -> None:
    assert any(script in c for c in hook_commands(event)), (
        f"{script} is not wired to {event} in .claude/settings.json"
    )


def test_f0_7_no_hook_script_is_orphaned() -> None:
    """The other direction: a script nobody calls is a check nobody runs."""
    wired = " ".join(
        command for event in EXPECTED_WIRING for command in hook_commands(event)
    )
    orphans = sorted(p.name for p in SCRIPTS.glob("*.sh") if p.name not in wired)
    assert orphans == [], f"scripts not wired in settings.json: {orphans}"


def test_f0_7_every_wired_script_exists_and_is_executable() -> None:
    for event in EXPECTED_WIRING:
        for command in hook_commands(event):
            for name in (p.name for p in SCRIPTS.glob("*.sh")):
                if name in command:
                    script = SCRIPTS / name
                    assert script.is_file(), f"{name} is wired but missing"
                    assert os.access(script, os.X_OK), f"{name} is not executable"


@pytest.mark.parametrize(
    ("event", "expected_matcher"),
    [
        ("PreToolUse", "Edit|Write"),
        ("PreToolUse", "Bash"),
        ("PostToolUse", "Edit|Write"),
    ],
)
def test_f0_7_hook_matchers_cover_the_right_tools(
    event: str, expected_matcher: str
) -> None:
    matchers = [m.get("matcher") for m in settings().get("hooks", {}).get(event, [])]
    assert expected_matcher in matchers, matchers


def test_f0_7_hook_commands_use_claude_project_dir() -> None:
    """A relative path would resolve against whatever cwd the tool call had."""
    for event in EXPECTED_WIRING:
        for command in hook_commands(event):
            assert "CLAUDE_PROJECT_DIR" in command, command


# --------------------------------------------------------------------------------------
# F0-7 / PROP-004 — the permission layer in settings.json must agree with the hook
#
# `permissions.deny` is consulted *before* the PreToolUse hook runs, so a deny entry
# the hook disagrees with wins and the hook's decision is never reached. That is how
# `Bash(git tag *)` kept refusing `git tag -l` after block_git_writes.sh was fixed.
# --------------------------------------------------------------------------------------


def permissions(kind: str) -> list[str]:
    perms: Any = settings().get("permissions", {}).get(kind, [])
    assert isinstance(perms, list), f"permissions.{kind} must be a list"
    return [str(entry) for entry in perms]


# RULEBOOK §3c as permission patterns. `tag` and `stash` are deliberately absent: a
# deny entry matches the whole subcommand, so `Bash(git tag *)` also refuses the
# read-only `git tag -l` that §3a allows. Those two subcommands are left to
# block_git_writes.sh, which decides on the arguments as well (PROP-004).
DENIED_GIT_SUBCOMMANDS = (
    "add",
    "commit",
    "push",
    "merge",
    "rebase",
    "reset",
    "checkout",
    "switch",
    "restore",
    "clean",
    "cherry-pick",
    "revert",
    "rm",
    "mv",
    "am",
    "apply",
    "pull",
    "fetch",
    "filter-branch",
    "update-ref",
    "gc",
)

# The exact read-only forms §3a allows. Exact, not globbed: `Bash(git branch *)` would
# also allow `git branch -D main`.
READ_ONLY_GIT_FORMS = (
    "git branch --show-current",
    "git branch --list",
    "git tag --list",
    "git tag -l",
    "git stash list",
    "git worktree list",
    "git submodule status",
)


@pytest.mark.parametrize("subcommand", DENIED_GIT_SUBCOMMANDS)
def test_f0_7_settings_deny_covers_every_rulebook_3c_write(subcommand: str) -> None:
    """§3c: Rudra runs git writes. The permission layer refuses them before the hook."""
    assert f"Bash(git {subcommand} *)" in permissions("deny")


@pytest.mark.parametrize("subcommand", ["tag", "stash"])
def test_f0_7_settings_does_not_deny_a_mixed_subcommand_wide(subcommand: str) -> None:
    """PROP-004: a subcommand-wide deny vetoes the read-only form the hook allows."""
    assert f"Bash(git {subcommand} *)" not in permissions("deny")


@pytest.mark.parametrize("form", READ_ONLY_GIT_FORMS)
def test_f0_7_settings_allows_each_read_only_git_form(form: str) -> None:
    """§3a: read-only git runs without a prompt."""
    assert f"Bash({form})" in permissions("allow")


@pytest.mark.parametrize("form", READ_ONLY_GIT_FORMS)
def test_f0_7_read_only_git_forms_pass_the_hook_too(form: str) -> None:
    """Both layers, one answer: an allow in settings.json is void if the hook blocks."""
    assert git_verdict(form) == ALLOW, (
        f"{form!r} is allowed in settings but hook-blocked"
    )


@pytest.mark.parametrize(
    "command",
    [f"git {subcommand}" for subcommand in DENIED_GIT_SUBCOMMANDS]
    # `tag` and `stash` left the deny list, so the hook alone carries their writes.
    # Bare `git tag` lists and is read-only; bare `git stash` means `git stash push`.
    + ["git tag v1.0.0", "git tag -d v1.0.0", "git stash", "git stash pop"],
)
def test_f0_7_denied_git_subcommands_are_blocked_by_the_hook_too(command: str) -> None:
    """The other direction: every pattern in deny must also fall to the hook."""
    assert git_verdict(command) == BLOCK, f"{command!r} must be blocked"


@pytest.mark.parametrize(
    "pattern",
    [
        "Read(./.env)",
        "Read(./.env.*)",
        "Read(./secrets/**)",
        "Edit(./.env)",
        "Edit(./.env.*)",
        "Edit(./secrets/**)",
    ],
)
def test_f0_7_settings_denies_secrets_in_both_directions(pattern: str) -> None:
    """§3c: never read or edit a secret. The path hook is the second layer."""
    assert pattern in permissions("deny")


# --------------------------------------------------------------------------------------
# F0-7 — format_file.sh: formats the Python just edited, nothing else
# --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "docs/RULEBOOK.md",
        "specs/00-foundation.md",
        "logs/work/2026-12-06_P0-7.md",
        "sim/run_all.sh",
        "docker-compose.yml",
    ],
)
def test_f0_7_format_file_leaves_non_python_alone(path: str) -> None:
    """It must never rewrite docs, specs, sim or Markdown (the script says so)."""
    target = REPO_ROOT / path
    before = target.read_bytes() if target.exists() else None
    result = run_hook(FORMAT_FILE, edit_payload(str(target)))
    assert result.returncode == ALLOW
    if before is not None:
        assert target.read_bytes() == before, f"{path} was rewritten"


def test_f0_7_format_file_never_blocks_an_edit(tmp_path: Path) -> None:
    """PostToolUse formatting runs after the edit; failing it would only confuse."""
    broken = tmp_path / "services" / "x.py"
    broken.parent.mkdir(parents=True)
    broken.write_text("def f(:\n")
    result = run_hook(FORMAT_FILE, edit_payload(str(broken)), project_dir=tmp_path)
    assert result.returncode == ALLOW


def test_f0_7_format_file_formats_python_in_the_go_zone(tmp_path: Path) -> None:
    ugly = tmp_path / "libs" / "ugly.py"
    ugly.parent.mkdir(parents=True)
    ugly.write_text("x  =  {'a':1,'b':2}\n")
    result = run_hook(FORMAT_FILE, edit_payload(str(ugly)), project_dir=tmp_path)
    assert result.returncode == ALLOW
    assert ugly.read_text() == 'x = {"a": 1, "b": 2}\n', ugly.read_text()


# --------------------------------------------------------------------------------------
# F0-7 — the agents, skills and rules that make up the rest of the kit
# --------------------------------------------------------------------------------------


def frontmatter(path: Path) -> dict[str, Any]:
    """The YAML block between the first two `---` lines of a Markdown file."""
    text = path.read_text(encoding="utf-8")
    assert text.startswith("---\n"), f"{path} has no frontmatter"
    _, block, _ = text.split("---\n", 2)
    loaded: Any = yaml.safe_load(block)
    assert isinstance(loaded, dict), f"{path} frontmatter is not a mapping"
    return dict(loaded)


# RULEBOOK §3a names these two as usable without asking; redteam is named in
# .claude/rules/guardrails.md.
EXPECTED_AGENTS = ("redteam", "spec-reviewer", "test-writer")
EXPECTED_SKILLS = (
    "add-collector",
    "add-eval-case",
    "handoff",
    "propose-change",
    "start-task",
)
EXPECTED_RULES = ("guardrails", "k8s", "python")


def test_f0_7_every_expected_agent_exists() -> None:
    found = tuple(sorted(p.stem for p in (CLAUDE_DIR / "agents").glob("*.md")))
    assert found == EXPECTED_AGENTS


@pytest.mark.parametrize("agent", EXPECTED_AGENTS)
def test_f0_7_agents_declare_name_description_and_tools(agent: str) -> None:
    meta = frontmatter(CLAUDE_DIR / "agents" / f"{agent}.md")
    assert meta.get("name") == agent, f"{agent}.md name must match its filename"
    assert str(meta.get("description", "")).strip(), f"{agent} needs a description"
    tools = str(meta.get("tools", ""))
    assert tools.strip(), f"{agent} must declare its tools"
    assert "Read" in tools


def test_f0_7_review_agents_cannot_edit() -> None:
    """spec-reviewer reviews and never edits (its own first line); enforce it."""
    tools = str(
        frontmatter(CLAUDE_DIR / "agents" / "spec-reviewer.md").get("tools", "")
    )
    assert "Edit" not in tools and "Write" not in tools, tools


def test_f0_7_every_expected_skill_exists() -> None:
    found = tuple(
        sorted(p.parent.name for p in (CLAUDE_DIR / "skills").glob("*/SKILL.md"))
    )
    assert found == EXPECTED_SKILLS


@pytest.mark.parametrize("skill", EXPECTED_SKILLS)
def test_f0_7_skills_declare_name_and_description(skill: str) -> None:
    meta = frontmatter(CLAUDE_DIR / "skills" / skill / "SKILL.md")
    assert meta.get("name") == skill, f"{skill} name must match its folder"
    assert str(meta.get("description", "")).strip(), f"{skill} needs a description"


@pytest.mark.parametrize("skill", ["start-task", "handoff"])
def test_f0_7_session_ritual_skills_are_invoked_by_rudra_only(skill: str) -> None:
    """RULEBOOK §8: Rudra runs these; Claude must not start them on a hunch."""
    meta = frontmatter(CLAUDE_DIR / "skills" / skill / "SKILL.md")
    assert meta.get("disable-model-invocation") is True


def test_f0_7_every_expected_rule_exists() -> None:
    found = tuple(sorted(p.stem for p in (CLAUDE_DIR / "rules").glob("*.md")))
    assert found == EXPECTED_RULES


@pytest.mark.parametrize("rule", EXPECTED_RULES)
def test_f0_7_rules_declare_the_paths_they_govern(rule: str) -> None:
    meta = frontmatter(CLAUDE_DIR / "rules" / f"{rule}.md")
    paths = meta.get("paths")
    assert isinstance(paths, list) and paths, (
        f"{rule}.md must list the paths it governs"
    )
    assert all(isinstance(p, str) and p for p in paths), paths
