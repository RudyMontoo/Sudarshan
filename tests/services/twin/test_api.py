"""DT-1, DT-3, DT-6 — the HTTP surface (spec 02 §Interfaces)."""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Iterator
from uuid import UUID, uuid4

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sudarshan_twin.api import TwinServices, mount
from sudarshan_twin.call_sites import CallSiteRow
from sudarshan_twin.sbom import DependencyRow
from sudarshan_twin.stores import (
    InMemoryCallSiteStore,
    InMemoryDependencyStore,
    InMemoryRepoStore,
    InMemorySnapshotQueueStore,
)

from tests._support import fake_secret

SECRET = fake_secret("webhook")
URL = "https://github.com/o/r"


@pytest.fixture
def services() -> TwinServices:
    return TwinServices(
        repos=InMemoryRepoStore(),
        dependencies=InMemoryDependencyStore(),
        call_sites=InMemoryCallSiteStore(),
        queue=InMemorySnapshotQueueStore(),
        webhook_secret=SECRET,
    )


@pytest.fixture
def client(services: TwinServices) -> Iterator[TestClient]:
    with TestClient(mount(FastAPI(), services)) as test_client:
        yield test_client


def push_body(commit: str = "a" * 40, url: str = URL) -> bytes:
    return json.dumps(
        {
            "ref": "refs/heads/main",
            "after": commit,
            "repository": {"clone_url": url, "default_branch": "main"},
            "head_commit": {"id": commit, "timestamp": "2026-12-14T09:00:00+00:00"},
        }
    ).encode()


def signed(body: bytes, secret: str = SECRET) -> dict[str, str]:
    digest = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return {
        "X-Hub-Signature-256": f"sha256={digest}",
        "Content-Type": "application/json",
    }


# ------------------------------------------------------------------ DT-1 · register


def test_dt1_registering_a_repo_returns_its_id(client: TestClient) -> None:
    response = client.post("/repos", json={"url": URL, "default_branch": "main"})

    assert response.status_code == 201
    assert response.json()["url"] == URL
    assert response.json()["id"]


def test_dt1_register_runs_an_initial_snapshot(
    client: TestClient, services: TwinServices
) -> None:
    """DT-1: "Initial full snapshot on register" — queued, not run inline."""
    client.post("/repos", json={"url": URL, "default_branch": "main"})

    assert isinstance(services.queue, InMemorySnapshotQueueStore)
    assert services.queue.depth() == 1
    claimed = services.queue.claim()
    assert claimed is not None
    assert claimed.commit == "main"  # the branch; the worker resolves the head


def test_dt1_registering_the_same_url_twice_is_a_conflict(client: TestClient) -> None:
    client.post("/repos", json={"url": URL, "default_branch": "main"})
    second = client.post("/repos", json={"url": URL, "default_branch": "main"})

    assert second.status_code == 409


def test_dt9_registering_with_a_test_command_marks_it_overridden(
    client: TestClient, services: TwinServices
) -> None:
    """DT-9: "overridable in registration" — the value given at `POST /repos` must
    survive every snapshot detection run after it (task log §7)."""
    response = client.post(
        "/repos",
        json={"url": URL, "default_branch": "main", "test_command": "tox"},
    )

    assert response.status_code == 201
    repo = services.repos.by_url(URL)
    assert repo is not None
    assert repo.test_command == "tox"
    assert repo.test_command_overridden is True


def test_dt9_registering_without_a_test_command_is_not_overridden(
    client: TestClient, services: TwinServices
) -> None:
    client.post("/repos", json={"url": URL, "default_branch": "main"})

    repo = services.repos.by_url(URL)
    assert repo is not None
    assert repo.test_command is None
    assert repo.test_command_overridden is False


def test_dt1_registering_a_url_with_a_credential_is_rejected(
    client: TestClient,
) -> None:
    """§9a.1 at the API edge."""
    response = client.post(
        "/repos",
        json={
            "url": f"https://x:{fake_secret('url-credential')}@github.com/o/r",
            "default_branch": "main",
        },
    )

    assert response.status_code == 400
    assert "credential" in response.json()["detail"]


# ------------------------------------------------------------------ DT-1 · webhook


def test_dt1_a_signed_push_for_a_known_repo_is_accepted(
    client: TestClient, services: TwinServices
) -> None:
    client.post("/repos", json={"url": URL, "default_branch": "main"})
    body = push_body()

    response = client.post("/webhooks/github", content=body, headers=signed(body))

    assert response.status_code == 202
    assert response.json()["queued"] is True
    assert isinstance(services.queue, InMemorySnapshotQueueStore)
    assert services.queue.depth() == 2  # the registration snapshot, plus this push


def test_dt1_an_unsigned_push_is_401(client: TestClient) -> None:
    client.post("/repos", json={"url": URL, "default_branch": "main"})
    body = push_body()

    response = client.post(
        "/webhooks/github", content=body, headers={"Content-Type": "application/json"}
    )

    assert response.status_code == 401


def test_dt1_a_wrongly_signed_push_is_401(client: TestClient) -> None:
    client.post("/repos", json={"url": URL, "default_branch": "main"})
    body = push_body()

    response = client.post(
        "/webhooks/github", content=body, headers=signed(body, "wrong-secret")
    )

    assert response.status_code == 401


def test_the_401_does_not_explain_why_the_signature_failed(client: TestClient) -> None:
    """Telling a caller whether the prefix, the digest or the secret was the problem is
    free help for the next forging attempt."""
    body = push_body()
    response = client.post(
        "/webhooks/github", content=body, headers=signed(body, "wrong-secret")
    )

    detail = response.json()["detail"].lower()
    assert "secret" not in detail
    assert "mismatch" not in detail


def test_an_unsigned_push_never_reaches_the_parser(client: TestClient) -> None:
    """§9a.3: the body here is not JSON. A 401 (not a 400) proves the signature check
    ran first — if parsing came first this would be a parse error."""
    response = client.post(
        "/webhooks/github",
        content=b"not json at all {{{",
        headers={"Content-Type": "application/json"},
    )

    assert response.status_code == 401


def test_a_signed_but_malformed_push_is_400(client: TestClient) -> None:
    body = b"not json at all {{{"
    response = client.post("/webhooks/github", content=body, headers=signed(body))

    assert response.status_code == 400


def test_a_replayed_delivery_does_not_queue_twice(
    client: TestClient, services: TwinServices
) -> None:
    """§Edge cases: "Webhook replay"."""
    client.post("/repos", json={"url": URL, "default_branch": "main"})
    body = push_body()

    first = client.post("/webhooks/github", content=body, headers=signed(body))
    second = client.post("/webhooks/github", content=body, headers=signed(body))

    assert first.json()["queued"] is True
    assert second.json()["queued"] is False
    assert isinstance(services.queue, InMemorySnapshotQueueStore)
    assert services.queue.depth() == 2  # registration + one push, not two pushes


def test_a_push_for_an_unregistered_repo_is_accepted_but_not_queued(
    client: TestClient,
) -> None:
    """GitHub delivers for repos nobody registered; a 4xx would make it retry
    forever."""
    body = push_body(url="https://github.com/someone/else")
    response = client.post("/webhooks/github", content=body, headers=signed(body))

    assert response.status_code == 202
    assert response.json()["queued"] is False


def test_the_signature_is_verified_over_the_exact_bytes(client: TestClient) -> None:
    """Re-serialising the JSON before verifying would change the octets and break every
    real delivery; this body has whitespace a round trip would not reproduce."""
    client.post("/repos", json={"url": URL, "default_branch": "main"})
    body = (
        b'{"after":"'
        + b"a" * 40
        + b'",  "repository":{"clone_url":"'
        + URL.encode()
        + b'"}}'
    )

    response = client.post("/webhooks/github", content=body, headers=signed(body))

    assert response.status_code == 202
    assert response.json()["queued"] is True


# ------------------------------------------------------- DT-3, DT-6 · the read side


def row(package: str, *, ecosystem: str = "pypi", direct: bool = True) -> DependencyRow:
    return DependencyRow(
        ecosystem=ecosystem,
        package=package,
        version="1.0.0",
        manifest_path="requirements.txt",
        direct=direct,
        scope="runtime",
        purl=f"pkg:{ecosystem}/{package}@1.0.0",
        pinned=True,
        vendored=False,
    )


def test_dt3_dependencies_are_listed_for_a_repo(
    client: TestClient, services: TwinServices
) -> None:
    repo_id = client.post("/repos", json={"url": URL}).json()["id"]
    services.dependencies.replace(
        UUID(repo_id), [row("pyyaml"), row("urllib3", direct=False)]
    )

    response = client.get(f"/repos/{repo_id}/dependencies")

    assert response.status_code == 200
    assert {d["package"] for d in response.json()} == {"pyyaml", "urllib3"}


def test_dt3_dependencies_can_be_filtered_to_direct(
    client: TestClient, services: TwinServices
) -> None:
    repo_id = client.post("/repos", json={"url": URL}).json()["id"]
    services.dependencies.replace(
        UUID(repo_id), [row("pyyaml"), row("urllib3", direct=False)]
    )

    direct = client.get(f"/repos/{repo_id}/dependencies?direct=true").json()
    transitive = client.get(f"/repos/{repo_id}/dependencies?direct=false").json()

    assert [d["package"] for d in direct] == ["pyyaml"]
    assert [d["package"] for d in transitive] == ["urllib3"]


def test_dependencies_of_an_unknown_repo_is_404(client: TestClient) -> None:
    assert client.get(f"/repos/{uuid4()}/dependencies").status_code == 404


def test_dt6_package_lookup_returns_the_repos_that_depend_on_it(
    client: TestClient, services: TwinServices
) -> None:
    """DT-6 / ADR-002, the lookup Filters will make in P1-10."""
    repo_id = client.post("/repos", json={"url": URL}).json()["id"]
    services.dependencies.replace(UUID(repo_id), [row("pyyaml")])

    response = client.get("/packages/pypi/pyyaml/repos")

    assert response.status_code == 200
    assert response.json()["repo_ids"] == [repo_id]


def test_dt6_the_lookup_normalises_the_name_it_is_given(
    client: TestClient, services: TwinServices
) -> None:
    """An advisory says `PyYAML`; the rows say `pyyaml`. Both sides normalise or the
    lookup silently returns nothing (DT-4)."""
    repo_id = client.post("/repos", json={"url": URL}).json()["id"]
    services.dependencies.replace(UUID(repo_id), [row("pyyaml")])

    response = client.get("/packages/pypi/PyYAML/repos")

    assert response.json()["package"] == "pyyaml"
    assert response.json()["repo_ids"] == [repo_id]


def test_dt6_a_scoped_npm_name_survives_the_url_path(
    client: TestClient, services: TwinServices
) -> None:
    """`@babel/core` contains a slash, so the route has to accept a path segment with
    one — otherwise every scoped package 404s."""
    repo_id = client.post("/repos", json={"url": URL}).json()["id"]
    services.dependencies.replace(UUID(repo_id), [row("@babel/core", ecosystem="npm")])

    response = client.get("/packages/npm/@babel/core/repos")

    assert response.status_code == 200
    assert response.json()["package"] == "@babel/core"
    assert response.json()["repo_ids"] == [repo_id]


def test_dt6_a_package_nobody_depends_on_is_an_empty_list_not_a_404(
    client: TestClient,
) -> None:
    """ "No repo uses this" is a real, useful answer for Filters; 404 would conflate it
    with "that is not a package"."""
    response = client.get("/packages/pypi/nothing-uses-this/repos")

    assert response.status_code == 200
    assert response.json()["repo_ids"] == []


def test_dt6_an_unknown_ecosystem_is_404(client: TestClient) -> None:
    assert client.get("/packages/rubygems/rails/repos").status_code == 404


# ------------------------------------------------------------- DT-5, DT-6 · call sites


def call_site(
    package: str, symbol: str, *, file: str = "app.py", line: int = 1
) -> CallSiteRow:
    return CallSiteRow(package=package, symbol=symbol, file=file, line=line)


def test_dt5_call_sites_are_listed_for_a_repo(
    client: TestClient, services: TwinServices
) -> None:
    repo_id = client.post("/repos", json={"url": URL}).json()["id"]
    services.call_sites.replace(
        UUID(repo_id),
        [
            call_site("yaml", "yaml.load", line=12),
            call_site("yaml", "yaml.dump", line=20),
        ],
    )

    response = client.get(f"/repos/{repo_id}/call-sites")

    assert response.status_code == 200
    assert {(c["symbol"], c["line"]) for c in response.json()} == {
        ("yaml.load", 12),
        ("yaml.dump", 20),
    }


def test_dt6_call_sites_can_be_filtered_by_package_and_symbol(
    client: TestClient, services: TwinServices
) -> None:
    """DT-5/DT-6: `?package=&symbol=` are spec 02 §Interfaces' own filters, backed by
    the `call_site_by_package` index."""
    repo_id = client.post("/repos", json={"url": URL}).json()["id"]
    services.call_sites.replace(
        UUID(repo_id),
        [call_site("yaml", "yaml.load"), call_site("requests", "requests.get")],
    )

    by_package = client.get(f"/repos/{repo_id}/call-sites?package=yaml").json()
    by_symbol = client.get(f"/repos/{repo_id}/call-sites?symbol=requests.get").json()

    assert [c["symbol"] for c in by_package] == ["yaml.load"]
    assert [c["package"] for c in by_symbol] == ["requests"]


def test_call_sites_of_an_unknown_repo_is_404(client: TestClient) -> None:
    assert client.get(f"/repos/{uuid4()}/call-sites").status_code == 404


@pytest.mark.parametrize(
    "body",
    [
        {"url": "https://evil.example/o/r"},
        {"url": "http://github.com/o/r"},
        {"url": "file:///etc"},
        {"url": URL, "default_branch": "--upload-pack=id"},
        {"url": URL, "default_branch": ""},
    ],
)
def test_dt1_registering_anything_but_a_github_repo_is_rejected(
    body: dict[str, str], client: TestClient, services: TwinServices
) -> None:
    """The worker clones what is registered here, with our token (SEC-clone-token)."""
    response = client.post("/repos", json=body)

    assert response.status_code == 400
    assert isinstance(services.queue, InMemorySnapshotQueueStore)
    assert services.queue.depth() == 0


def test_dt1_a_push_reaches_a_repo_registered_without_dot_git(
    client: TestClient, services: TwinServices
) -> None:
    """GitHub's `clone_url` always ends in `.git`. An exact match would ignore every
    push to a repo registered by its ordinary address."""
    client.post("/repos", json={"url": "https://github.com/o/plain"})
    body = json.dumps(
        {
            "ref": "refs/heads/main",
            "after": "c" * 40,
            "repository": {"clone_url": "https://github.com/o/plain.git"},
        }
    ).encode()

    response = client.post("/webhooks/github", content=body, headers=signed(body))

    assert response.json()["queued"] is True
