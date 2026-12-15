"""Every table the Digital Twin owns, as a Protocol plus two implementations.

P1-7: `repo` (DT-1), `dependency` (DT-2 … DT-4, DT-6, DT-8) and `snapshot_queue`
(PROP-012). `owner` arrives with DT-7 in P1-9.

The Protocol-plus-two-implementations shape is the Sensor Mesh's (`services/sensor_mesh/
.../stores.py`) and it is here for the same reason: the snapshot runner and the webhook
are then testable without Postgres, and a psycopg method that drifts away from its
in-memory twin is a mypy error rather than a 3 a.m. surprise.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any, Literal, Protocol
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from sudarshan_common.db import SchemaConnection

from sudarshan_twin.call_sites import CallSiteRow
from sudarshan_twin.owners import OwnerRule
from sudarshan_twin.sbom import DependencyRow

SnapshotState = Literal["queued", "running", "done", "failed"]


class RepoAlreadyRegistered(Exception):
    """`repo.url` is UNIQUE and this URL is already a twin."""


@dataclass(frozen=True)
class Repo:
    """One row of `repo` (spec 02 §Tables)."""

    id: UUID
    url: str
    default_branch: str
    service_name: str | None = None
    last_commit: str | None = None
    last_snapshot_at: datetime | None = None
    test_command: str | None = None  # DT-9, filled in P1-9
    residency: str | None = None
    # DT-9: True iff `test_command` came from `POST /repos`, not detection. Asked and
    # approved by Rudra (P1-9 task log §9) so `set_test_command` can refresh the
    # detected value on every snapshot without ever overwriting an explicit choice —
    # neither `test_command` alone nor the spec's table definition can tell the two
    # apart, which is the whole reason this column exists.
    test_command_overridden: bool = False


@dataclass(frozen=True)
class QueuedSnapshot:
    """A claimed row of `snapshot_queue`."""

    repo_id: UUID
    commit: str
    committed_at: datetime | None
    attempts: int


def check_url_carries_no_credential(url: str) -> None:
    """Refuse a clone URL with userinfo in it (Rudra's condition, task log §9a.1).

    `https://x-access-token:<token>@github.com/o/r` is the shape a token takes when
    it is smuggled into a URL, and `repo.url` is read back into log lines, API
    responses and error messages. Refusing at the store is the one place every writer
    has to pass through, so the rule cannot be forgotten by a future caller.
    """
    if "@" in urlsplit(url).netloc:
        raise ValueError(
            "the clone URL carries a credential in its userinfo; store the plain URL "
            "and supply the token from the environment at clone time instead"
        )


class RepoStore(Protocol):
    """`repo(id, url UNIQUE, default_branch, …)` (spec 02 §Tables, DT-1)."""

    def register(
        self,
        *,
        url: str,
        default_branch: str,
        service_name: str | None = None,
        test_command: str | None = None,
    ) -> Repo: ...
    def get(self, repo_id: UUID) -> Repo | None: ...
    def by_url(self, url: str) -> Repo | None: ...
    def mark_snapshot(self, repo_id: UUID, *, commit: str, at: datetime) -> None: ...

    def set_test_command(self, repo_id: UUID, command: str | None) -> None:
        """DT-9: a snapshot's detected command, or a no-op.

        `command=None` means the snapshot found no signal, and a `None` write must
        never erase whatever was already stored — the only honest reading of "this
        run found nothing" is "leave the previous answer alone", not "no repo has a
        test command after all". A write is also a no-op when the repo's
        `test_command_overridden` is `True`: an explicit registration choice outlives
        every snapshot that runs after it.
        """
        ...


class DependencyStore(Protocol):
    """`dependency(...)` + the `dependency_by_package` index (DT-2 … DT-6, DT-8)."""

    def replace(self, repo_id: UUID, rows: list[DependencyRow]) -> None: ...
    def for_repo(
        self, repo_id: UUID, *, direct: bool | None = None
    ) -> list[DependencyRow]: ...
    def repos_for_package(self, ecosystem: str, package: str) -> list[UUID]: ...


class CallSiteStore(Protocol):
    """`call_site(repo_id, package, symbol, file, line)` (`docs/ARCHITECTURE.md`, DT-5,
    DT-8)."""

    def replace(self, repo_id: UUID, rows: list[CallSiteRow]) -> None: ...
    def for_repo(
        self,
        repo_id: UUID,
        *,
        package: str | None = None,
        symbol: str | None = None,
    ) -> list[CallSiteRow]: ...


class OwnerStore(Protocol):
    """`owner(repo_id, path_glob, owners)` (`docs/ARCHITECTURE.md` / spec 02 §Tables,
    DT-7, DT-8)."""

    def replace(self, repo_id: UUID, rows: list[OwnerRule]) -> None: ...
    def for_repo(self, repo_id: UUID) -> list[OwnerRule]: ...


class SnapshotQueueStore(Protocol):
    """`snapshot_queue(repo_id, commit, …)` (PROP-012, DT-1, DT-8)."""

    def enqueue(
        self, repo_id: UUID, *, commit: str, committed_at: datetime | None
    ) -> bool: ...
    def claim(self) -> QueuedSnapshot | None: ...
    def finish(self, repo_id: UUID, *, commit: str, state: SnapshotState) -> None: ...

    def requeue_stale(self) -> int:
        """Move every `running` row back to `queued`; returns how many moved.

        A `running` row means "claimed but never finished", which happens two ways: the
        worker crashed mid-snapshot, or the snapshot raised and the worker deliberately
        left it alone. Both want the same recovery, and doing it at the *start* of a
        pass
        rather than in the failure handler is what stops a failing repo from being
        re-claimed by the same pass — which would otherwise spend all of its `attempts`
        in one burst, with no gap for a transient upstream failure to clear.
        """
        ...


# ----------------------------------------------------------------------- in-memory


class InMemoryRepoStore:
    """`RepoStore` for unit tests."""

    def __init__(self) -> None:
        self._rows: dict[UUID, Repo] = {}

    def register(
        self,
        *,
        url: str,
        default_branch: str,
        service_name: str | None = None,
        test_command: str | None = None,
    ) -> Repo:
        check_url_carries_no_credential(url)
        if self.by_url(url) is not None:
            raise RepoAlreadyRegistered(url)
        repo = Repo(
            id=uuid4(),
            url=url,
            default_branch=default_branch,
            service_name=service_name,
            test_command=test_command,
            test_command_overridden=test_command is not None,
        )
        self._rows[repo.id] = repo
        return repo

    def get(self, repo_id: UUID) -> Repo | None:
        return self._rows.get(repo_id)

    def by_url(self, url: str) -> Repo | None:
        for repo in self._rows.values():
            if repo.url == url:
                return repo
        return None

    def set_test_command(self, repo_id: UUID, command: str | None) -> None:
        if command is None:
            return
        repo = self._rows[repo_id]
        if repo.test_command_overridden:
            return
        self._rows[repo_id] = replace(repo, test_command=command)

    def mark_snapshot(self, repo_id: UUID, *, commit: str, at: datetime) -> None:
        repo = self._rows[repo_id]
        self._rows[repo_id] = replace(repo, last_commit=commit, last_snapshot_at=at)

    def count(self) -> int:
        """`sudarshan_twin_repos_total`."""
        return len(self._rows)


class InMemoryDependencyStore:
    """`DependencyStore` for unit tests."""

    def __init__(self) -> None:
        self._rows: dict[UUID, list[DependencyRow]] = {}

    def replace(self, repo_id: UUID, rows: list[DependencyRow]) -> None:
        # A copy, and only this repo's key: the real statement is one DELETE scoped to
        # the repo followed by the INSERTs, and the fake has to lose a removed
        # dependency's row exactly as the real one does (DT-8).
        self._rows[repo_id] = list(rows)

    def for_repo(
        self, repo_id: UUID, *, direct: bool | None = None
    ) -> list[DependencyRow]:
        rows = list(self._rows.get(repo_id, []))
        if direct is None:
            return rows
        return [row for row in rows if row.direct is direct]

    def repos_for_package(self, ecosystem: str, package: str) -> list[UUID]:
        return [
            repo_id
            for repo_id, rows in self._rows.items()
            if any(r.ecosystem == ecosystem and r.package == package for r in rows)
        ]

    def count(self) -> int:
        """`sudarshan_twin_rows{table="dependency"}`."""
        return sum(len(rows) for rows in self._rows.values())


class InMemoryCallSiteStore:
    """`CallSiteStore` for unit tests."""

    def __init__(self) -> None:
        self._rows: dict[UUID, list[CallSiteRow]] = {}

    def replace(self, repo_id: UUID, rows: list[CallSiteRow]) -> None:
        self._rows[repo_id] = list(rows)

    def for_repo(
        self,
        repo_id: UUID,
        *,
        package: str | None = None,
        symbol: str | None = None,
    ) -> list[CallSiteRow]:
        rows = list(self._rows.get(repo_id, []))
        if package is not None:
            rows = [row for row in rows if row.package == package]
        if symbol is not None:
            rows = [row for row in rows if row.symbol == symbol]
        return rows

    def count(self) -> int:
        """`sudarshan_twin_rows{table="call_site"}`."""
        return sum(len(rows) for rows in self._rows.values())


class InMemoryOwnerStore:
    """`OwnerStore` for unit tests."""

    def __init__(self) -> None:
        self._rows: dict[UUID, list[OwnerRule]] = {}

    def replace(self, repo_id: UUID, rows: list[OwnerRule]) -> None:
        self._rows[repo_id] = list(rows)

    def for_repo(self, repo_id: UUID) -> list[OwnerRule]:
        return list(self._rows.get(repo_id, []))

    def count(self) -> int:
        """`sudarshan_twin_rows{table="owner"}`."""
        return sum(len(rows) for rows in self._rows.values())


class InMemorySnapshotQueueStore:
    """`SnapshotQueueStore` for unit tests."""

    def __init__(self) -> None:
        self._rows: dict[tuple[UUID, str], dict[str, Any]] = {}
        self._sequence = 0

    def _newest_committed_at(self, repo_id: UUID) -> datetime | None:
        seen = [
            row["committed_at"]
            for (rid, _), row in self._rows.items()
            if rid == repo_id and row["committed_at"] is not None
        ]
        return max(seen) if seen else None

    def enqueue(
        self, repo_id: UUID, *, commit: str, committed_at: datetime | None
    ) -> bool:
        if (repo_id, commit) in self._rows:
            return False  # replay: the PRIMARY KEY's job
        newest = self._newest_committed_at(repo_id)
        if committed_at is not None and newest is not None and committed_at <= newest:
            return False  # out-of-order push: only the newer commit wins
        self._sequence += 1
        self._rows[(repo_id, commit)] = {
            "committed_at": committed_at,
            "state": "queued",
            "attempts": 0,
            "enqueued_at": self._sequence,
        }
        return True

    def claim(self) -> QueuedSnapshot | None:
        queued = [
            (key, row) for key, row in self._rows.items() if row["state"] == "queued"
        ]
        if not queued:
            return None
        (repo_id, commit), row = min(queued, key=lambda item: item[1]["enqueued_at"])
        row["state"] = "running"
        row["attempts"] += 1
        return QueuedSnapshot(
            repo_id=repo_id,
            commit=commit,
            committed_at=row["committed_at"],
            attempts=int(row["attempts"]),
        )

    def finish(self, repo_id: UUID, *, commit: str, state: SnapshotState) -> None:
        self._rows[(repo_id, commit)]["state"] = state

    def requeue_stale(self) -> int:
        """Every `running` row back to `queued`. See the Protocol's note."""
        moved = 0
        for row in self._rows.values():
            if row["state"] == "running":
                row["state"] = "queued"
                moved += 1
        return moved

    def state_of(self, repo_id: UUID, commit: str) -> str:
        return str(self._rows[(repo_id, commit)]["state"])

    def depth(self) -> int:
        return len(self._rows)


# ------------------------------------------------------------------------ psycopg


class PostgresRepoStore:
    """`RepoStore` over `repo`."""

    COLUMNS = (
        "id, url, default_branch, service_name, last_commit, last_snapshot_at, "
        "test_command, residency, test_command_overridden"
    )

    def __init__(self, conn: SchemaConnection) -> None:
        self._conn = conn

    def _row(self, row: Any) -> Repo:
        return Repo(
            id=row[0],
            url=row[1],
            default_branch=row[2],
            service_name=row[3],
            last_commit=row[4],
            last_snapshot_at=row[5],
            test_command=row[6],
            residency=row[7],
            test_command_overridden=row[8],
        )

    def register(
        self,
        *,
        url: str,
        default_branch: str,
        service_name: str | None = None,
        test_command: str | None = None,
    ) -> Repo:
        check_url_carries_no_credential(url)
        repo_id = uuid4()
        # ON CONFLICT DO NOTHING rather than "check then insert": two registrations
        # racing would both pass a prior SELECT and the second would raise on the UNIQUE
        # constraint. An empty RETURNING is how this learns it lost the race.
        rows = self._conn.execute(
            "INSERT INTO repo (id, url, default_branch, service_name, test_command, "
            "test_command_overridden) VALUES (%s, %s, %s, %s, %s, %s) "
            "ON CONFLICT (url) DO NOTHING "
            f"RETURNING {self.COLUMNS}",
            (
                repo_id,
                url,
                default_branch,
                service_name,
                test_command,
                test_command is not None,
            ),
        ).fetchall()
        if not rows:
            raise RepoAlreadyRegistered(url)
        self._conn.commit()
        return self._row(rows[0])

    def get(self, repo_id: UUID) -> Repo | None:
        rows = self._conn.execute(
            f"SELECT {self.COLUMNS} FROM repo WHERE id = %s", (repo_id,)
        ).fetchall()
        return self._row(rows[0]) if rows else None

    def by_url(self, url: str) -> Repo | None:
        rows = self._conn.execute(
            f"SELECT {self.COLUMNS} FROM repo WHERE url = %s", (url,)
        ).fetchall()
        return self._row(rows[0]) if rows else None

    def mark_snapshot(self, repo_id: UUID, *, commit: str, at: datetime) -> None:
        self._conn.execute(
            "UPDATE repo SET last_commit = %s, last_snapshot_at = %s WHERE id = %s",
            (commit, at, repo_id),
        )
        self._conn.commit()

    def set_test_command(self, repo_id: UUID, command: str | None) -> None:
        if command is None:
            return
        # `AND test_command_overridden = false` in the WHERE clause, not a prior
        # SELECT: this is the same race-free shape as `register`'s `ON CONFLICT` — the
        # UPDATE itself decides whether the override wins, with no read-then-write gap
        # for a registration to land in between.
        self._conn.execute(
            "UPDATE repo SET test_command = %s "
            "WHERE id = %s AND test_command_overridden = false",
            (command, repo_id),
        )
        self._conn.commit()


class PostgresDependencyStore:
    """`DependencyStore` over `dependency`."""

    COLUMNS = (
        "ecosystem, package, version, manifest_path, direct, scope, purl, "
        "pinned, vendored"
    )

    def __init__(self, conn: SchemaConnection) -> None:
        self._conn = conn

    def replace(self, repo_id: UUID, rows: list[DependencyRow]) -> None:
        """DT-2: "upsert rows in one transaction (delete-then-insert per repo)".

        One transaction is the requirement and also the only safe shape: between the
        DELETE and the INSERTs this repo has *no* dependency rows, and a reader that
        committed in that gap would be told the repo depends on nothing — which Filters
        would read as "not affected" for every advisory.
        """
        try:
            self._conn.execute("DELETE FROM dependency WHERE repo_id = %s", (repo_id,))
            for row in rows:
                self._conn.execute(
                    "INSERT INTO dependency (repo_id, ecosystem, package, version, "
                    "manifest_path, direct, scope, purl, pinned, vendored) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                    (
                        repo_id,
                        row.ecosystem,
                        row.package,
                        row.version,
                        row.manifest_path,
                        row.direct,
                        row.scope,
                        row.purl,
                        row.pinned,
                        row.vendored,
                    ),
                )
            self._conn.commit()
        except Exception:
            self._conn.rollback()
            raise

    def for_repo(
        self, repo_id: UUID, *, direct: bool | None = None
    ) -> list[DependencyRow]:
        query = f"SELECT {self.COLUMNS} FROM dependency WHERE repo_id = %s"
        params: tuple[Any, ...] = (repo_id,)
        if direct is not None:
            query += " AND direct = %s"
            params = (repo_id, direct)
        return [
            DependencyRow(
                ecosystem=row[0],
                package=row[1],
                version=row[2],
                manifest_path=row[3],
                direct=row[4],
                scope=row[5],
                purl=row[6],
                pinned=row[7],
                vendored=row[8],
            )
            for row in self._conn.execute(query, params).fetchall()
        ]

    def repos_for_package(self, ecosystem: str, package: str) -> list[UUID]:
        """DT-6: one index scan on `dependency_by_package`, never a walk over repos."""
        return [
            row[0]
            for row in self._conn.execute(
                "SELECT DISTINCT repo_id FROM dependency "
                "WHERE ecosystem = %s AND package = %s",
                (ecosystem, package),
            ).fetchall()
        ]


class PostgresCallSiteStore:
    """`CallSiteStore` over `call_site`."""

    COLUMNS = "package, symbol, file, line"

    def __init__(self, conn: SchemaConnection) -> None:
        self._conn = conn

    def replace(self, repo_id: UUID, rows: list[CallSiteRow]) -> None:
        """DT-8, same delete-then-insert-per-repo shape as `PostgresDependencyStore
        .replace` and for the same reason: between the DELETE and the INSERTs a reader
        must never see "no call sites" committed as the answer."""
        try:
            self._conn.execute("DELETE FROM call_site WHERE repo_id = %s", (repo_id,))
            for row in rows:
                self._conn.execute(
                    "INSERT INTO call_site (repo_id, package, symbol, file, line) "
                    "VALUES (%s, %s, %s, %s, %s)",
                    (repo_id, row.package, row.symbol, row.file, row.line),
                )
            self._conn.commit()
        except Exception:
            self._conn.rollback()
            raise

    def for_repo(
        self,
        repo_id: UUID,
        *,
        package: str | None = None,
        symbol: str | None = None,
    ) -> list[CallSiteRow]:
        """DT-6: filters push onto `call_site_by_package (package, symbol)`, never a
        scan over every row of the repo."""
        query = f"SELECT {self.COLUMNS} FROM call_site WHERE repo_id = %s"
        params: list[Any] = [repo_id]
        if package is not None:
            query += " AND package = %s"
            params.append(package)
        if symbol is not None:
            query += " AND symbol = %s"
            params.append(symbol)
        return [
            CallSiteRow(package=row[0], symbol=row[1], file=row[2], line=row[3])
            for row in self._conn.execute(query, tuple(params)).fetchall()
        ]


class PostgresOwnerStore:
    """`OwnerStore` over `owner`."""

    COLUMNS = "path_glob, owners"

    def __init__(self, conn: SchemaConnection) -> None:
        self._conn = conn

    def replace(self, repo_id: UUID, rows: list[OwnerRule]) -> None:
        """DT-8, the same delete-then-insert-per-repo shape as `PostgresCallSiteStore
        .replace` and for the same reason. `rank` is each rule's 0-based position in
        `rows`, which is CODEOWNERS file order — `for_repo`'s `ORDER BY rank` is what
        makes `owners_for`'s last-match-wins deterministic (task log §9)."""
        try:
            self._conn.execute("DELETE FROM owner WHERE repo_id = %s", (repo_id,))
            for rank, row in enumerate(rows):
                self._conn.execute(
                    "INSERT INTO owner (repo_id, path_glob, owners, rank) "
                    "VALUES (%s, %s, %s, %s)",
                    (repo_id, row.path_glob, list(row.owners), rank),
                )
            self._conn.commit()
        except Exception:
            self._conn.rollback()
            raise

    def for_repo(self, repo_id: UUID) -> list[OwnerRule]:
        return [
            OwnerRule(path_glob=row[0], owners=tuple(row[1]))
            for row in self._conn.execute(
                f"SELECT {self.COLUMNS} FROM owner WHERE repo_id = %s ORDER BY rank",
                (repo_id,),
            ).fetchall()
        ]


class PostgresSnapshotQueueStore:
    """`SnapshotQueueStore` over `snapshot_queue`."""

    def __init__(self, conn: SchemaConnection) -> None:
        self._conn = conn

    def enqueue(
        self, repo_id: UUID, *, commit: str, committed_at: datetime | None
    ) -> bool:
        """False when this push should not become a snapshot (replay or out-of-order).

        The out-of-order test is a subquery inside the INSERT rather than a SELECT
        followed by an INSERT: two deliveries arriving together would both pass a
        separate read, and the older one would then overwrite the newer repo state.
        """
        # `%s::timestamptz IS NOT NULL` on the bare parameter: with no column or cast
        # to infer a type from, a `NULL` passed for `committed_at` (DT-1's initial
        # snapshot, which has none) leaves Postgres unable to plan the parameter at
        # all — `IndeterminateDatatype`, not the registration 500 it looks like from
        # the API side. Only a real Postgres run catches this; the in-memory store's
        # `is not None` never hits a planner.
        rows = self._conn.execute(
            "INSERT INTO snapshot_queue (repo_id, commit, committed_at, state) "
            "SELECT %s, %s, %s::timestamptz, 'queued' "
            "WHERE NOT EXISTS ("
            "  SELECT 1 FROM snapshot_queue"
            "  WHERE repo_id = %s AND committed_at IS NOT NULL"
            "    AND %s::timestamptz IS NOT NULL"
            "    AND committed_at >= %s::timestamptz"
            ") "
            "ON CONFLICT (repo_id, commit) DO NOTHING "
            "RETURNING commit",
            (repo_id, commit, committed_at, repo_id, committed_at, committed_at),
        ).fetchall()
        self._conn.commit()
        return bool(rows)

    def claim(self) -> QueuedSnapshot | None:
        """The oldest queued row, claimed atomically.

        `FOR UPDATE SKIP LOCKED` inside the subquery is what lets two workers run
        without
        both claiming the same snapshot: the second skips the locked row instead of
        blocking on it.
        """
        rows = self._conn.execute(
            "UPDATE snapshot_queue SET state = 'running', attempts = attempts + 1 "
            "WHERE (repo_id, commit) IN ("
            "  SELECT repo_id, commit FROM snapshot_queue WHERE state = 'queued'"
            "  ORDER BY enqueued_at LIMIT 1 FOR UPDATE SKIP LOCKED"
            ") RETURNING repo_id, commit, committed_at, attempts"
        ).fetchall()
        self._conn.commit()
        if not rows:
            return None
        row = rows[0]
        return QueuedSnapshot(
            repo_id=row[0], commit=row[1], committed_at=row[2], attempts=int(row[3])
        )

    def finish(self, repo_id: UUID, *, commit: str, state: SnapshotState) -> None:
        self._conn.execute(
            "UPDATE snapshot_queue SET state = %s WHERE repo_id = %s AND commit = %s",
            (state, repo_id, commit),
        )
        self._conn.commit()

    def requeue_stale(self) -> int:
        rows = self._conn.execute(
            "UPDATE snapshot_queue SET state = 'queued' WHERE state = 'running' "
            "RETURNING repo_id"
        ).fetchall()
        self._conn.commit()
        return len(rows)


def utcnow() -> datetime:
    """One clock for the service, so a test can replace it in one place."""
    return datetime.now(UTC)
