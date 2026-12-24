"""2 Digital Twin — the HTTP surface spec 02 §Interfaces declares.

| Method | Path | Requirement |
| --- | --- | --- |
| POST | `/repos` | DT-1 registration + initial full snapshot |
| POST | `/webhooks/github` | DT-1 HMAC-verified push → enqueue snapshot |
| GET | `/repos/{id}/dependencies?direct=` | DT-3 read side |
| GET | `/packages/{ecosystem}/{name}/repos` | DT-6 inverted-index lookup (ADR-002) |

The webhook handler is the security-critical one and its order is fixed (task log
§9a.3):
read the raw bytes → verify the signature → *only then* parse. `parse_push` is never
reached by an unauthenticated caller, and the signature is checked over the exact octets
GitHub signed rather than a re-serialised copy.

Neither handler does the work inline. A snapshot is a clone plus two Syft runs —
minutes, per the 10-minute cap — and GitHub's delivery would time out long before
that, so both
write a `snapshot_queue` row and return (PROP-012). `worker.py` drains it.
"""

from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID

from fastapi import APIRouter, FastAPI, Header, HTTPException, Request, status
from pydantic import BaseModel, Field

from sudarshan_twin.clone_source import check_clone_source
from sudarshan_twin.names import ECOSYSTEMS, normalise_package
from sudarshan_twin.stores import (
    CallSiteStore,
    DependencyStore,
    RepoAlreadyRegistered,
    RepoStore,
    SnapshotQueueStore,
    check_url_carries_no_credential,
)
from sudarshan_twin.webhook import (
    SIGNATURE_HEADER,
    BadSignature,
    MalformedPush,
    parse_push,
    verify_signature,
)


class RegisterRepo(BaseModel):
    """`POST /repos` body (spec 02 §Interfaces: `{url, default_branch,
    service_name?}`)."""

    url: str
    default_branch: str = "main"
    service_name: str | None = None
    # DT-9 says the detected test command is "overridable in registration"; detection
    # itself is P1-9, so this is the override arriving ahead of the detector.
    test_command: str | None = None


class RegisteredRepo(BaseModel):
    id: UUID
    url: str
    snapshot_queued: bool


class DependencyOut(BaseModel):
    """One `dependency` row, as spec 02 §Tables declares its columns."""

    ecosystem: str
    package: str
    version: str
    manifest_path: str
    direct: bool
    scope: str
    purl: str | None
    pinned: bool
    vendored: bool


class RepoList(BaseModel):
    ecosystem: str
    package: str
    repo_ids: list[UUID] = Field(default_factory=list)


class CallSiteOut(BaseModel):
    """One `call_site` row, as `docs/ARCHITECTURE.md` declares its columns."""

    package: str
    symbol: str
    file: str
    line: int


@dataclass
class TwinServices:
    """What the routes need. One object so `app.py` wires it once and tests can too."""

    repos: RepoStore
    dependencies: DependencyStore
    call_sites: CallSiteStore
    queue: SnapshotQueueStore
    webhook_secret: str


def build_router(services: TwinServices) -> APIRouter:
    router = APIRouter()

    @router.post("/repos", status_code=status.HTTP_201_CREATED)
    async def register_repo(body: RegisterRepo) -> RegisteredRepo:
        """DT-1: register, and queue the initial full snapshot.

        The snapshot is queued rather than run: registration should answer immediately,
        and the queue is also what makes the initial snapshot retryable. `commit` is the
        branch name here — the one case where the queue holds a ref instead of a sha,
        because at registration we do not yet know the head commit. The worker resolves
        it by fetching that branch.
        """
        try:
            check_url_carries_no_credential(body.url)  # first: the clearer message
            check_clone_source(url=body.url, ref=body.default_branch)
            repo = services.repos.register(
                url=body.url,
                default_branch=body.default_branch,
                service_name=body.service_name,
                test_command=body.test_command,
            )
        except RepoAlreadyRegistered as error:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"{body.url} is already registered",
            ) from error
        except ValueError as error:
            # Both messages are ours and carry no secret (§9a.1).
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)
            ) from error

        queued = services.queue.enqueue(
            repo.id, commit=body.default_branch, committed_at=None
        )
        return RegisteredRepo(id=repo.id, url=repo.url, snapshot_queued=queued)

    @router.post("/webhooks/github", status_code=status.HTTP_202_ACCEPTED)
    async def github_webhook(
        request: Request,
        x_hub_signature_256: str | None = Header(default=None),
    ) -> dict[str, object]:
        """DT-1. Verify, then parse, then enqueue — in that order (§9a.3)."""
        body = await request.body()

        try:
            verify_signature(
                body=body, header=x_hub_signature_256, secret=services.webhook_secret
            )
        except BadSignature as error:
            # 401 with no detail about *why*: telling a caller whether the secret is
            # unset, the prefix wrong or the digest mismatched is free help for forging
            # the next attempt.
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"invalid {SIGNATURE_HEADER}",
            ) from error

        try:
            push = parse_push(body)
        except MalformedPush as error:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)
            ) from error

        # GitHub always sends `….git`; people register the address without it too.
        repo = services.repos.by_url(push.clone_url) or services.repos.by_url(
            push.clone_url.removesuffix(".git")
        )
        if repo is None:
            # Not an error on our side: GitHub will happily deliver for a repo nobody
            # registered. 202 with `queued: false` says "received, nothing to do", which
            # keeps GitHub from retrying a delivery that will never become a snapshot.
            return {"queued": False, "reason": "repository is not registered"}

        queued = services.queue.enqueue(
            repo.id, commit=push.commit, committed_at=push.committed_at
        )
        return {"queued": queued, "repo_id": str(repo.id), "commit": push.commit}

    @router.get("/repos/{repo_id}/dependencies")
    async def repo_dependencies(
        repo_id: UUID, direct: bool | None = None
    ) -> list[DependencyOut]:
        """DT-3's read side. `?direct=true` is the filter spec 02 §Interfaces names."""
        if services.repos.get(repo_id) is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail=f"no repo {repo_id}"
            )
        return [
            DependencyOut(
                ecosystem=row.ecosystem,
                package=row.package,
                version=row.version,
                manifest_path=row.manifest_path,
                direct=row.direct,
                scope=row.scope,
                purl=row.purl,
                pinned=row.pinned,
                vendored=row.vendored,
            )
            for row in services.dependencies.for_repo(repo_id, direct=direct)
        ]

    @router.get("/repos/{repo_id}/call-sites")
    async def repo_call_sites(
        repo_id: UUID, package: str | None = None, symbol: str | None = None
    ) -> list[CallSiteOut]:
        """DT-5's read side: `?package=&symbol=` are the filters spec 02 §Interfaces
        names."""
        if services.repos.get(repo_id) is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail=f"no repo {repo_id}"
            )
        return [
            CallSiteOut(
                package=row.package, symbol=row.symbol, file=row.file, line=row.line
            )
            for row in services.call_sites.for_repo(
                repo_id, package=package, symbol=symbol
            )
        ]

    @router.get("/packages/{ecosystem}/{name:path}/repos")
    async def package_repos(ecosystem: str, name: str) -> RepoList:
        """DT-6 / ADR-002: which repos depend on this package.

        `{name:path}` because an npm scoped name contains a slash (`@babel/core`) and
        would otherwise be split across two path segments and 404.

        The name is normalised on the way in (DT-4), so a caller asking about `PyYAML`
        finds the rows stored as `pyyaml`. That is the whole point of the normalisation:
        both sides of the index have to agree, and a lookup miss is silent.
        """
        if ecosystem not in ECOSYSTEMS:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"{ecosystem!r} is not one of {ECOSYSTEMS}",
            )
        try:
            package = normalise_package(ecosystem, name)
        except ValueError as error:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)
            ) from error

        return RepoList(
            ecosystem=ecosystem,
            package=package,
            repo_ids=services.dependencies.repos_for_package(ecosystem, package),
        )

    return router


def mount(app: FastAPI, services: TwinServices) -> FastAPI:
    app.include_router(build_router(services))
    return app
