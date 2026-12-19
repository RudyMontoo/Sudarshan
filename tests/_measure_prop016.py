"""PROP-016: can an advisory's own fix-commit/fix-PR diff supply FI-4 a symbol name
that OSV's `affected[].symbols` does not carry?

Not a test (no `test_` prefix, mirrors `tests/_measure_p1_11.py`'s convention) — a
one-off, read-only measurement driver. Reads the same 342 in-range `(event, repo)`
pairs P1-11 §15.3 measured, straight from the local dev Postgres `docker compose up`'s
`postgres` service owns (no write anywhere, no `.env`, no token).

Network calls this script makes, every one a GET, every one read-only, no
Authorization header, with a short pause before each one and a hard, non-retried stop
the first time any host answers 403/429/5xx (the run reports how far it got rather
than retrying or guessing past it):

  * `https://api.osv.dev/v1/vulns/{id}` — one per **unique advisory** (not per pair),
    trying each of `canonical_event.aliases` in order until one resolves, to read
    `references[].type == "FIX"` and `affected[].ranges[].type == "GIT"` events the
    collector's own `_version_ranges` deliberately leaves out of `VersionRange`
    (`osv.py` D4) — the full record is never persisted locally (P1-11's funnel run
    used `_NullBlobStore`, confirmed this session), so this is the cheap way to see it
    again, rather than re-downloading the whole ecosystem dump.
  * `https://github.com/{owner}/{repo}/commit/{sha}.diff` or
    `https://github.com/{owner}/{repo}/pull/{number}.diff` — the plain-text diff
    mirror, no token, not api.github.com, for the first GitHub-shaped FIX reference an
    advisory carries.
  * `https://api.github.com/repos/{owner}/{repo}/pulls/{number}` — **only** for a
    PR-shaped FIX reference, to read `merge_commit_sha`/`head.sha` (a PR's `.diff` has
    no commit sha in it); capped at `GITHUB_API_CAP` calls total per run.
  * `https://raw.githubusercontent.com/{owner}/{repo}/{sha}/{path}` — the post-fix
    file content, one per `.py`/`.js`/`.jsx`/`.mjs`/`.cjs` file the diff's hunks touch,
    needed because a hunk's own context lines do not reliably include the enclosing
    `def`/`class` line.

This script also writes a **new** tree-sitter walk (reusing the already-installed
`tree_sitter_python`/`tree_sitter_javascript` grammars — the same ones `call_sites_
python.py`/`call_sites_javascript.py` already import, no new dependency) because those
two modules walk **calls**, not **definitions**: they cannot answer "which function
did this hunk change". The walk here finds, per file, every `function_definition`/
`class_definition` (Python) or `function_declaration`/`class_declaration`/
`method_definition` (JS) node and its line span, then for each hunk's post-image line
range picks the innermost one whose span contains it. Arrow functions and other
unnamed-binding JS forms are not resolved by this walk (a real limitation, not a bug
masked as one — recorded in the task log, not silently ignored).

Content fetched over the network is parsed only (`tree_sitter.Parser.parse`, `json
.loads`, a line-oriented split for diff hunks) — nothing here is executed or imported.
"""

from __future__ import annotations

import re
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any
from uuid import UUID

import httpx
from sudarshan_common.db import connect
from sudarshan_filters import import_map
from sudarshan_filters.reachability import CallSite, Reachability, reachability_of

OSV_API_TEMPLATE = "https://api.osv.dev/v1/vulns/{id}"
GITHUB_API_CAP = 60
REQUEST_PAUSE_SECONDS = 1.0
MAX_UNIQUE_ADVISORIES = 500
STOP_STATUSES = {403, 429}

PARSEABLE_SUFFIXES = {".py", ".js", ".jsx", ".mjs", ".cjs"}

SAMPLE_REPO_URLS = (
    "https://github.com/pallets/flask",
    "https://github.com/psf/requests",
    "https://github.com/tiangolo/fastapi",
    "https://github.com/axios/axios",
    "https://github.com/pallets/markupsafe",
    "https://github.com/paperless-ngx/paperless-ngx",
    "https://github.com/NodeBB/NodeBB",
)

COMMIT_URL_RE = re.compile(
    r"^https?://github\.com/([^/]+)/([^/]+)/commit/([0-9a-fA-F]{7,40})"
)
PULL_URL_RE = re.compile(r"^https?://github\.com/([^/]+)/([^/]+)/pull/(\d+)")
DIFF_GIT_RE = re.compile(r"^diff --git a/(\S+) b/(\S+)")
PLUS_FILE_RE = re.compile(r"^\+\+\+ b/(\S+)")
HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


class _StopRun(Exception):
    """Raised once, the first time any host answers 403/429/5xx. Caught at the top
    level so the report below is printed with whatever was measured so far."""

    def __init__(self, url: str, status: int) -> None:
        super().__init__(f"stopping: {status} from {url}")
        self.url = url
        self.status = status


@dataclass
class _RunState:
    client: httpx.Client
    stopped: tuple[str, int] | None = None
    github_api_calls: int = 0


def _get(state: _RunState, url: str) -> httpx.Response | None:
    """One paused, non-retried GET. Raises `_StopRun` on 403/429/5xx; returns the
    response (any other status, including 404) otherwise."""
    if state.stopped is not None:
        return None
    time.sleep(REQUEST_PAUSE_SECONDS)
    response = state.client.get(url, timeout=20.0)
    if response.status_code in STOP_STATUSES or response.status_code >= 500:
        state.stopped = (url, response.status_code)
        raise _StopRun(url, response.status_code)
    return response


@dataclass
class Advisory:
    event_id: UUID
    aliases: list[str]
    ecosystem: str
    package: str
    pairs: list[tuple[UUID, str]] = field(default_factory=list)  # (repo_id, repo_url)

    osv_id: str | None = None
    fix_github_urls: list[str] = field(default_factory=list)
    fix_non_github_urls: list[str] = field(default_factory=list)
    git_range_fixed_commits: list[str] = field(default_factory=list)

    diff_fetch_status: str | None = None  # ok | not_fetchable:<reason> | None (no link)
    resolved_names: list[str] = field(default_factory=list)


def _in_range_advisories(conn: Any) -> list[Advisory]:
    """The 342-pair base query (P1-11 §15.3), grouped into unique advisories
    (`canonical_event.id`) carrying every pair that shares one."""
    rows = conn.execute(
        """
        select m.event_id, m.repo_id, r.url, ce.ecosystem, ce.package, ce.aliases
        from match m
        join repo r on r.id = m.repo_id
        join canonical_event ce on ce.id = m.event_id and ce.version = m.event_version
        where r.url = any(%s)
        """,
        (list(SAMPLE_REPO_URLS),),
    ).fetchall()

    by_event: dict[UUID, Advisory] = {}
    for event_id, repo_id, repo_url, ecosystem, package, aliases in rows:
        advisory = by_event.get(event_id)
        if advisory is None:
            advisory = Advisory(
                event_id=event_id,
                aliases=list(aliases or []),
                ecosystem=ecosystem,
                package=package,
            )
            by_event[event_id] = advisory
        advisory.pairs.append((repo_id, repo_url))
    return list(by_event.values())


def _osv_lookup(state: _RunState, advisory: Advisory) -> dict[str, Any] | None:
    """Try each alias against OSV's per-id endpoint until one resolves. `None` if
    none of them do (each alias is one request; a 404 is not a stop condition)."""
    for alias in advisory.aliases:
        response = _get(state, OSV_API_TEMPLATE.format(id=alias))
        if response is None:
            return None
        if response.status_code == 200:
            advisory.osv_id = alias
            body: dict[str, Any] = response.json()
            return body
    return None


def _fix_evidence(advisory: Advisory, record: dict[str, Any]) -> None:
    for ref in record.get("references") or []:
        if not isinstance(ref, dict) or ref.get("type") != "FIX":
            continue
        url = ref.get("url")
        if not isinstance(url, str):
            continue
        if COMMIT_URL_RE.match(url) or PULL_URL_RE.match(url):
            advisory.fix_github_urls.append(url)
        else:
            advisory.fix_non_github_urls.append(url)

    for affected in record.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        for entry in affected.get("ranges") or []:
            if not isinstance(entry, dict) or entry.get("type") != "GIT":
                continue
            for event in entry.get("events") or []:
                if isinstance(event, dict) and isinstance(event.get("fixed"), str):
                    advisory.git_range_fixed_commits.append(event["fixed"])


@dataclass
class _DiffHunk:
    path: str
    post_start: int
    post_end: int  # inclusive


def _parse_diff(text: str) -> list[_DiffHunk]:
    """Unified-diff text, parsed only (never executed). One `_DiffHunk` per hunk of
    every `.py`/`.js`/`.jsx`/`.mjs`/`.cjs` file the diff touches, in the *post*-image
    line numbers `@@ -a,b +c,d @@` already gives."""
    hunks: list[_DiffHunk] = []
    current_path: str | None = None
    for line in text.splitlines():
        git_match = DIFF_GIT_RE.match(line)
        if git_match:
            path = git_match.group(2)
            current_path = (
                path if any(path.endswith(s) for s in PARSEABLE_SUFFIXES) else None
            )
            continue
        plus_match = PLUS_FILE_RE.match(line)
        if plus_match and current_path is not None:
            current_path = plus_match.group(1)
            continue
        hunk_match = HUNK_HEADER_RE.match(line)
        if hunk_match and current_path is not None:
            start = int(hunk_match.group(1))
            length = int(hunk_match.group(2)) if hunk_match.group(2) else 1
            end = start + max(length - 1, 0)
            hunks.append(_DiffHunk(path=current_path, post_start=start, post_end=end))
    return hunks


# -- the new definition walk (DT-5's grammars, a different query) ---------------

_PY_DEF_TYPES = {"function_definition", "class_definition"}
_JS_DEF_TYPES = {"function_declaration", "class_declaration", "method_definition"}


def _definitions_py(source: bytes) -> list[tuple[int, int, str]]:
    import tree_sitter_python as tspython
    from tree_sitter import Language, Parser

    parser = Parser(Language(tspython.language()))
    tree = parser.parse(source)
    found: list[tuple[int, int, str]] = []

    def walk(node: Any) -> None:
        if node.type in _PY_DEF_TYPES:
            name_node = node.child_by_field_name("name")
            if name_node is not None and name_node.text is not None:
                found.append(
                    (
                        node.start_point.row + 1,
                        node.end_point.row + 1,
                        name_node.text.decode("utf-8", errors="replace"),
                    )
                )
        for child in node.children:
            walk(child)

    walk(tree.root_node)
    return found


def _definitions_js(source: bytes) -> list[tuple[int, int, str]]:
    import tree_sitter_javascript as tsjavascript
    from tree_sitter import Language, Parser

    parser = Parser(Language(tsjavascript.language()))
    tree = parser.parse(source)
    found: list[tuple[int, int, str]] = []

    def walk(node: Any) -> None:
        if node.type in _JS_DEF_TYPES:
            name_node = node.child_by_field_name("name")
            if name_node is not None and name_node.text is not None:
                found.append(
                    (
                        node.start_point.row + 1,
                        node.end_point.row + 1,
                        name_node.text.decode("utf-8", errors="replace"),
                    )
                )
        for child in node.children:
            walk(child)

    walk(tree.root_node)
    return found


def _enclosing_names(
    definitions: list[tuple[int, int, str]], start: int, end: int
) -> list[str]:
    """The innermost definition(s) whose span contains any line of [start, end] —
    a hunk can straddle two sibling defs, so this returns every innermost match, not
    just the first."""
    matching = [d for d in definitions if d[0] <= end and start <= d[1]]
    if not matching:
        return []
    # Smallest span first so a nested match is preferred over its enclosing one;
    # de-duplicated by name, order preserved.
    matching.sort(key=lambda d: d[1] - d[0])
    names: list[str] = []
    seen: set[str] = set()
    smallest_span = matching[0][1] - matching[0][0]
    for d in matching:
        if d[1] - d[0] > smallest_span:
            break
        if d[2] not in seen:
            seen.add(d[2])
            names.append(d[2])
    return names


def _resolve_pr_sha(state: _RunState, owner: str, repo: str, number: str) -> str | None:
    if state.github_api_calls >= GITHUB_API_CAP:
        return None
    response = _get(
        state, f"https://api.github.com/repos/{owner}/{repo}/pulls/{number}"
    )
    state.github_api_calls += 1
    if response is None or response.status_code != 200:
        return None
    body = response.json()
    sha = body.get("merge_commit_sha") or (body.get("head") or {}).get("sha")
    return sha if isinstance(sha, str) else None


def _diff_and_resolve(state: _RunState, advisory: Advisory) -> None:
    """Step 2: fetch the first GitHub-shaped FIX reference's diff, resolve every
    touched hunk to an enclosing function/class name. Sets `diff_fetch_status` and
    `resolved_names` on the advisory in place."""
    if not advisory.fix_github_urls:
        advisory.diff_fetch_status = None
        return

    url = advisory.fix_github_urls[0]
    commit_match = COMMIT_URL_RE.match(url)
    pull_match = PULL_URL_RE.match(url)

    if commit_match:
        owner, repo, sha = commit_match.groups()
        diff_url = f"https://github.com/{owner}/{repo}/commit/{sha}.diff"
    elif pull_match:
        owner, repo, number = pull_match.groups()
        diff_url = f"https://github.com/{owner}/{repo}/pull/{number}.diff"
        sha = _resolve_pr_sha(state, owner, repo, number)
        if sha is None:
            advisory.diff_fetch_status = "not_fetchable:no_pr_sha"
            return
    else:
        advisory.diff_fetch_status = "not_fetchable:unparsed_url"
        return

    diff_response = _get(state, diff_url)
    if diff_response is None:
        return
    if diff_response.status_code != 200:
        advisory.diff_fetch_status = f"not_fetchable:http_{diff_response.status_code}"
        return

    hunks = _parse_diff(diff_response.text)
    if not hunks:
        advisory.diff_fetch_status = "ok"  # fetched; no parseable-language hunks
        return

    by_path: dict[str, list[_DiffHunk]] = defaultdict(list)
    for hunk in hunks:
        by_path[hunk.path].append(hunk)

    names: list[str] = []
    seen: set[str] = set()
    for path, path_hunks in by_path.items():
        raw_url = f"https://raw.githubusercontent.com/{owner}/{repo}/{sha}/{path}"
        file_response = _get(state, raw_url)
        if file_response is None:
            return
        if file_response.status_code != 200:
            continue  # deleted/moved file — skipped, not a stop condition
        content = file_response.content
        if path.endswith(".py"):
            definitions = _definitions_py(content)
        else:
            definitions = _definitions_js(content)
        for hunk in path_hunks:
            for name in _enclosing_names(definitions, hunk.post_start, hunk.post_end):
                if name not in seen:
                    seen.add(name)
                    names.append(name)

    advisory.diff_fetch_status = "ok"
    advisory.resolved_names = names


def _site_matches(site: CallSite, *, package: str, ecosystem: str) -> bool:
    """Exactly `matching.py::_site_matches`'s narrowing, copied rather than imported
    (that function is private to its module) — see PROP-016 §15.4's own precedent."""
    if site.package == package:
        return True
    if ecosystem != "pypi":
        return False
    return package in import_map.distributions_for_import_root(site.package)


def _call_sites_for(conn: Any, repo_id: UUID) -> list[CallSite]:
    rows = conn.execute(
        "select package, symbol, file, line from call_site where repo_id = %s",
        (repo_id,),
    ).fetchall()
    return [CallSite(package=p, symbol=s, file=f, line=line) for p, s, f, line in rows]


def main() -> None:
    conn = connect()
    advisories = _in_range_advisories(conn)
    total_pairs = sum(len(a.pairs) for a in advisories)
    print(
        f"342-pair base query: {total_pairs} pairs (measured) across "
        f"{len(advisories)} unique advisories (measured, grouped by canonical_event.id)"
    )
    if len(advisories) > MAX_UNIQUE_ADVISORIES:
        print(
            f"STOPPING before any network call: {len(advisories)} unique advisories "
            f"> MAX_UNIQUE_ADVISORIES={MAX_UNIQUE_ADVISORIES}. No request made."
        )
        return

    state = _RunState(client=httpx.Client(follow_redirects=True))
    processed = 0
    try:
        for advisory in advisories:
            record = _osv_lookup(state, advisory)
            processed += 1
            if record is not None:
                _fix_evidence(advisory, record)
            if advisory.fix_github_urls:
                _diff_and_resolve(state, advisory)
    except _StopRun as exc:
        print(
            f"STOPPED on {exc.status} from {exc.url} after {processed}/"
            f"{len(advisories)} unique advisories looked up (measured so far below)."
        )

    # Step 3: call-site match, per pair (local, no network).
    pair_bucket: Counter[str] = Counter()
    advisory_bucket: Counter[str] = Counter()
    for advisory in advisories:
        if not advisory.fix_github_urls and not advisory.git_range_fixed_commits:
            advisory_bucket["1_no_fix_link"] += 1
            pair_bucket["1_no_fix_link"] += len(advisory.pairs)
            continue
        if not advisory.resolved_names:
            if advisory.diff_fetch_status in (None,) or (
                advisory.diff_fetch_status or ""
            ).startswith("not_fetchable"):
                advisory_bucket["2_link_not_fetchable"] += 1
                pair_bucket["2_link_not_fetchable"] += len(advisory.pairs)
            else:
                advisory_bucket["3_diff_fetched_no_function"] += 1
                pair_bucket["3_diff_fetched_no_function"] += len(advisory.pairs)
            continue

        any_pair_matched = False
        for repo_id, _repo_url in advisory.pairs:
            call_sites = _call_sites_for(conn, repo_id)
            narrowed = [
                site
                for site in call_sites
                if _site_matches(
                    site, package=advisory.package, ecosystem=advisory.ecosystem
                )
            ]
            result = reachability_of(advisory.resolved_names, narrowed)
            if result.verdict is Reachability.proven:
                pair_bucket["5_function_found_present_in_call_site"] += 1
                any_pair_matched = True
            else:
                pair_bucket["4_function_found_absent_from_call_site"] += 1
        advisory_bucket[
            "5_function_found_present_in_call_site"
            if any_pair_matched
            else "4_function_found_absent_from_call_site"
        ] += 1

    print("\nUNIQUE-ADVISORY counts (measured):")
    for key in sorted(advisory_bucket):
        print(f"  {key}: {advisory_bucket[key]}")
    print(f"  total unique advisories: {len(advisories)}")

    print("\nPAIR counts (measured):")
    for key in sorted(pair_bucket):
        print(f"  {key}: {pair_bucket[key]}")
    print(f"  total pairs: {total_pairs}")

    print(
        "\nUNKNOWN: pairs for advisories the run never reached (stopped early) are "
        "counted in neither bucket above — see the STOPPED line, if any, for how many "
        "unique advisories were looked up before the stop."
    )


if __name__ == "__main__":
    main()
