#!/usr/bin/env bash
# PreToolUse hook (Bash): block every git command that changes history, the index or
# the working tree. Rudra runs those by hand (docs/RULEBOOK.md §6). Exit 2 = block and
# tell Claude why.
#
# Read-only git is allowed (§3a) and that includes the read-only *forms* of the five
# subcommands that both read and write - branch, tag, stash, worktree, submodule.
# `git branch --show-current` and `git stash list` touch nothing, so they pass; a
# positional argument or any flag outside the read-only allowlist does not. The rule is
# default-deny: refusing a read costs a round trip, allowing a write costs the rulebook.
#
# The decision needs the subcommand *and* its arguments, which one regex cannot express
# honestly, so it lives in python3 - the same shape as check_worklog.sh and
# log_tool_use.sh. `shlex` with punctuation_chars splits on shell operators and keeps a
# quoted string as one token, so `echo "git commit"` is prose, not a command.
input="$(cat)"
printf '%s' "$input" | python3 -c '
import json, re, shlex, sys

ALLOW, BLOCK = 0, 2

# Always a write (docs/RULEBOOK.md §3c). fetch and pull are here because they also call
# the network, which is ASK FIRST (§3b).
WRITES = {
    "add", "commit", "push", "merge", "rebase", "reset", "checkout", "switch",
    "restore", "clean", "cherry-pick", "revert", "rm", "mv", "am", "apply",
    "pull", "fetch", "filter-branch", "update-ref", "gc",
}

# Global options taking a separate value, so the value is not mistaken for the
# subcommand: `git -C . push` must still read as `push`.
VALUE_OPTS = {
    "-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path",
    "--config-env", "--super-prefix",
}

# Read-only flags. Anything absent here - -d -D -m -M -c -C -u --set-upstream-to,
# --unset-upstream, --delete, --move, --copy, --track, --edit-description, -a/-f on
# tag - is a write and falls through to the block.
BRANCH_LONG = {
    "--show-current", "--list", "--all", "--remotes", "--verbose", "--merged",
    "--no-merged", "--contains", "--no-contains", "--points-at", "--format",
    "--sort", "--color", "--no-color", "--ignore-case", "--quiet", "--omit-empty",
}
BRANCH_SHORT = set("arvliq")

TAG_LONG = {
    "--list", "--contains", "--no-contains", "--merged", "--no-merged",
    "--points-at", "--format", "--sort", "--column", "--no-column",
    "--ignore-case", "--omit-empty",
}
TAG_SHORT = set("li")
TAG_N = re.compile(r"^-n[0-9]*$")

# Subcommands whose read-only forms are named sub-subcommands. Bare `git stash` means
# `git stash push`, so an empty argument list is a write.
SUBSUB = {
    "stash": {"list", "show"},
    "worktree": {"list"},
    "submodule": {"status", "summary"},
}

SHORT_FLAG = re.compile(r"^-[A-Za-z]+$")
STOP = {";", "&&", "||", "|", "&", "(", ")", ">", "<", ">>", "<<", "\n"}


def flags_only(args, long_ok, short_ok, extra=None):
    """True when every argument is a read-only flag and nothing is positional.

    A positional argument to branch or tag names the ref to create, rename or delete,
    so its presence alone is enough to refuse. Value-taking flags are accepted in
    --flag=value form only; --contains HEAD reads as a positional and is refused.
    """
    for arg in args:
        if not arg.startswith("-"):
            return False
        if extra is not None and extra.match(arg):
            continue
        if arg.startswith("--"):
            if arg.split("=", 1)[0] in long_ok:
                continue
            return False
        if SHORT_FLAG.match(arg) and set(arg[1:]) <= short_ok:
            continue
        return False
    return True


def is_write(sub, args):
    if sub in WRITES:
        return True
    if sub == "branch":
        return not flags_only(args, BRANCH_LONG, BRANCH_SHORT)
    if sub == "tag":
        return not flags_only(args, TAG_LONG, TAG_SHORT, TAG_N)
    if sub in SUBSUB:
        return not (args and args[0] in SUBSUB[sub])
    return False


def invocations(tokens):
    """Every (subcommand, args) a git call in the token stream would run."""
    found, i, n = [], 0, len(tokens)
    while i < n:
        token = tokens[i]
        if token != "git" and not token.endswith("/git"):
            i += 1
            continue
        j = i + 1
        while j < n and tokens[j].startswith("-"):      # skip git global options
            j += 2 if tokens[j] in VALUE_OPTS else 1
        if j >= n or tokens[j] in STOP:                 # bare `git`, or `git --version`
            i = j + 1
            continue
        k, args = j + 1, []
        while k < n and tokens[k] not in STOP:
            args.append(tokens[k])
            k += 1
        found.append((tokens[j], args))
        i = k
    return found


def main():
    try:
        payload = json.load(sys.stdin)
    except ValueError:
        return ALLOW
    command = (payload.get("tool_input") or {}).get("command") or ""
    if not command:
        return ALLOW
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        tokens = list(lexer)
    except ValueError:                 # unbalanced quote: fall back, still decide
        tokens = command.split()
    for sub, args in invocations(tokens):
        if is_write(sub, args):
            sys.stderr.write(
                "BLOCKED: `git " + sub + "` changes history, the index or the working "
                "tree. Rudra runs git writes, not Claude (docs/RULEBOOK.md §6): put the "
                "exact commands in the task log Hand-off section instead (/handoff). "
                "Read-only git is fine - status, diff, log, show, blame, "
                "branch --show-current, tag -l, stash list.\n"
            )
            return BLOCK
    return ALLOW


try:
    sys.exit(main())
except Exception as exc:               # fail closed: an unparsed git call is a risk
    sys.stderr.write(
        "BLOCKED: block_git_writes.sh could not decide whether this command writes ("
        + type(exc).__name__ + ": " + str(exc) + "). Refusing by default "
        "(docs/RULEBOOK.md §6). Ask Rudra.\n"
    )
    sys.exit(2)
'
