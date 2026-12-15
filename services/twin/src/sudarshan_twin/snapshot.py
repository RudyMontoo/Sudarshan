"""DT-2 and DT-8 — one snapshot: clone, scan, parse, replace, record.

The whole job in one function, with every external edge (git, syft, object storage,
Postgres) arriving as a Protocol. That is what makes `test_snapshot.py` able to assert
the orchestration — including the failure paths, which are the interesting ones — with
no network and no syft binary.

Two orderings carry the weight:

* **The rows are replaced only after the SBOM parses.** Everything before that can fail,
  and a failure must leave the previous snapshot's rows exactly where they were:
  §Edge cases says a huge repo is "marked stale", and stale has to mean *the old
  answer*, not *no answer*. An emptied `dependency` table reads to Filters as "this
  repo depends on nothing", which silently turns every true match into a miss.
* **`repo.last_commit` moves last.** It means "what the stored rows describe", so
  advancing it on a failed run would make a stale twin look fresh and
  `sudarshan_twin_staleness_seconds` report a lie.
"""

from __future__ import annotations

import shutil
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol
from uuid import UUID

from sudarshan_twin.call_sites import (
    DEFAULT_MAX_FILE_BYTES,
    DEFAULT_TIMEOUT_SECONDS,
    extract_call_sites,
)
from sudarshan_twin.clone import RepoCloner
from sudarshan_twin.owners import discover_owner_rules
from sudarshan_twin.sbom import parse_sbom
from sudarshan_twin.stores import (
    CallSiteStore,
    DependencyStore,
    OwnerStore,
    RepoStore,
    utcnow,
)
from sudarshan_twin.syft import SyftRunner
from sudarshan_twin.test_command import detect_test_command

SBOM_KEY_TEMPLATE = "sbom/{repo_id}/{commit}.cdx.json"


class SbomBlobStore(Protocol):
    """The slice of `sudarshan_common.blobstore.BlobStore` this module uses."""

    def put_json(self, key: str, payload: object) -> str: ...


@dataclass(frozen=True)
class SnapshotResult:
    """What one snapshot did.

    Counts rather than metrics, following the Sensor Mesh (`ingest.py`): no
    `prometheus_client` exists in the repo yet, so each part returns its numbers and the
    mapping to spec 02 §Metrics lives here —
    `sudarshan_twin_snapshot_seconds` → `seconds`,
    `sudarshan_twin_rows{table="dependency"}` → `dependencies`,
    `sudarshan_twin_rows{table="call_site"}` → `call_sites`,
    `sudarshan_twin_rows{table="owner"}` → `owners`,
    `sudarshan_twin_snapshot_failures_total` → an exception from this function.
    """

    repo_id: UUID
    commit: str
    dependencies: int
    call_sites: int
    owners: int
    seconds: float
    sbom_uri: str


def take_snapshot(
    *,
    repo_id: UUID,
    commit: str,
    repo_store: RepoStore,
    dependency_store: DependencyStore,
    call_site_store: CallSiteStore,
    owner_store: OwnerStore,
    cloner: RepoCloner,
    syft: SyftRunner,
    blobs: SbomBlobStore,
    workspace: Path | None = None,
    call_site_max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    call_site_timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
) -> SnapshotResult:
    """Snapshot `commit` of `repo_id`. DT-2.

    `workspace` is where the checkout goes; a temporary directory by default. It is
    removed in a `finally`, because the tree is untrusted content with no reason to
    outlive the scan, and one directory per push would otherwise fill the disk.
    """
    repo = repo_store.get(repo_id)
    if repo is None:
        raise LookupError(f"repo {repo_id} is not registered")

    started = time.monotonic()
    owns_workspace = workspace is None
    root = (
        Path(tempfile.mkdtemp(prefix="sudarshan-twin-"))
        if workspace is None
        else workspace
    )
    checkout = root / "repo"

    try:
        # `commit` may be a branch name (DT-1's initial snapshot asks for the default
        # branch, since at registration time nobody knows the head yet). Everything
        # stored below uses the *resolved* commit the checkout returns, so a branch
        # name never ends up in `repo.last_commit` or the SBOM's object key.
        resolved_commit = cloner.clone(
            url=repo.url, commit=commit, into=checkout
        ).commit

        # Two scans, because Syft drops dev dependencies by default and never labels
        # them — see `sbom.py` and the task log §3a.1.
        runtime_sbom = syft.run(checkout, include_dev=False)
        full_sbom = syft.run(checkout, include_dev=True)

        rows = parse_sbom(runtime=runtime_sbom, full=full_sbom)

        # DT-5, over the same checkout while it is still on disk. Never raises for file
        # content (see call_sites.py); a dependency row from Syft is still correct even
        # when a call-site row is missing, so this must not be able to fail the
        # snapshot.
        call_site_rows = extract_call_sites(
            checkout,
            max_file_bytes=call_site_max_file_bytes,
            timeout_seconds=call_site_timeout_seconds,
        )

        # DT-7 and DT-9, the same untrusted-root-file shape as the call-site scan
        # above: both read only what is already on disk from the clone, and neither
        # can fail the snapshot — a missing CODEOWNERS or test-command signal is a
        # real, storable answer ("no owners", "leave test_command alone"), not an
        # error.
        owner_rows = discover_owner_rules(checkout)
        detected_test_command = detect_test_command(checkout)

        # The SBOM goes to object storage before the rows go to Postgres: it is the
        # evidence for what the rows say, and spec 02 §Tables gives it a fixed key.
        sbom_uri = blobs.put_json(
            SBOM_KEY_TEMPLATE.format(repo_id=repo_id, commit=resolved_commit),
            runtime_sbom,
        )

        # Every table is only replaced after everything parsed — see the module
        # docstring's first ordering rule, which applies to owners exactly as it does
        # to dependencies and call sites.
        dependency_store.replace(repo_id, rows)
        call_site_store.replace(repo_id, call_site_rows)
        owner_store.replace(repo_id, owner_rows)
        # `set_test_command` is its own no-op when nothing was detected or the repo's
        # `test_command` was set at registration (DT-9) — never `repo_store
        # .mark_snapshot`'s job, which only ever advances `last_commit` /
        # `last_snapshot_at`.
        repo_store.set_test_command(repo_id, detected_test_command)
        at = utcnow()
        repo_store.mark_snapshot(repo_id, commit=resolved_commit, at=at)

        return SnapshotResult(
            repo_id=repo_id,
            commit=resolved_commit,
            dependencies=len(rows),
            call_sites=len(call_site_rows),
            owners=len(owner_rows),
            seconds=time.monotonic() - started,
            sbom_uri=sbom_uri,
        )
    finally:
        if owns_workspace:
            shutil.rmtree(root, ignore_errors=True)
        else:
            shutil.rmtree(checkout, ignore_errors=True)
