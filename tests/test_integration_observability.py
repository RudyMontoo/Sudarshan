"""EO-1 and EO-1b against the real MLflow and Langfuse in compose.

Marked `integration`, so `make check` never runs it. Start the stack first:

    docker compose up -d mlflow
    docker compose --profile tracing up -d langfuse-web langfuse-worker

Each test skips itself, with a reason, when its server is not reachable. The keys are
the compose defaults unless the environment overrides them.
"""

from __future__ import annotations

import contextlib
import os
import time
import uuid
from typing import Any

import httpx
import pytest
from langfuse import Langfuse
from psycopg.conninfo import make_conninfo
from sudarshan_common import tracing
from sudarshan_common.db import connect, postgres_dsn
from sudarshan_common.tracing import TRACING_ENV_VAR, llm_span

pytestmark = pytest.mark.integration

MLFLOW_URL = os.environ.get("MLFLOW_TRACKING_URI", "http://localhost:5000")
LANGFUSE_ENV = {
    TRACING_ENV_VAR: "langfuse",
    "LANGFUSE_BASE_URL": os.environ.get("LANGFUSE_BASE_URL", "http://localhost:3000"),
    "LANGFUSE_PUBLIC_KEY": os.environ.get("LANGFUSE_PUBLIC_KEY", "pk-lf-sudarshan-dev"),
    "LANGFUSE_SECRET_KEY": os.environ.get("LANGFUSE_SECRET_KEY", "sk-lf-sudarshan-dev"),
}


def require(url: str, name: str) -> None:
    try:
        httpx.get(url, timeout=5).raise_for_status()
    except httpx.HTTPError as exc:
        pytest.skip(f"{name} not reachable at {url}: {exc}")


def mlflow_api(method: str, path: str, **kwargs: Any) -> Any:
    response = httpx.request(
        method, f"{MLFLOW_URL}/api/2.0/{path}", timeout=30, **kwargs
    )
    response.raise_for_status()
    return response


def test_eo1_a_run_lands_in_postgres_and_its_artifact_comes_back() -> None:
    require(f"{MLFLOW_URL}/health", "MLflow")
    name = f"eo1-integration-{uuid.uuid4().hex}"
    experiment = mlflow_api(
        "POST", "mlflow/experiments/create", json={"name": name}
    ).json()["experiment_id"]
    try:
        run = mlflow_api(
            "POST",
            "mlflow/runs/create",
            json={"experiment_id": experiment, "start_time": int(time.time() * 1000)},
        ).json()["run"]["info"]
        assert run["artifact_uri"].startswith("mlflow-artifacts:/")
        metric = {"run_id": run["run_id"], "key": "precision", "value": 0.8}
        mlflow_api(
            "POST",
            "mlflow/runs/log-metric",
            json=metric | {"timestamp": int(time.time() * 1000)},
        )
        relative = run["artifact_uri"].removeprefix("mlflow-artifacts:/").lstrip("/")
        artifact = f"mlflow-artifacts/artifacts/{relative}/proof.txt"
        mlflow_api("PUT", artifact, content=b"kept in the object store")

        assert mlflow_api("GET", artifact).content == b"kept in the object store"
        with connect(make_conninfo(postgres_dsn(), dbname="mlflow")) as connection:
            row = connection.execute(
                "SELECT value FROM metrics WHERE run_uuid = %s AND key = 'precision'",
                (run["run_id"],),
            ).fetchone()
        assert row is not None and row[0] == 0.8
        mlflow_api("DELETE", artifact)  # leaves nothing behind in the bucket
    finally:
        mlflow_api(
            "POST", "mlflow/experiments/delete", json={"experiment_id": experiment}
        )


def test_eo1b_a_span_sent_to_langfuse_is_read_back_by_its_trace_id() -> None:
    """ADR-008's one integration test."""
    require(f"{LANGFUSE_ENV['LANGFUSE_BASE_URL']}/api/public/health", "Langfuse")
    with llm_span(
        "eo1b-integration",
        env=LANGFUSE_ENV,
        model="claude-opus-5-5",
        prompt_version="integration@v1",
        item_id="item-integration",
        lane="normal",
    ) as span:
        span.set_usage(100, 20, 50, 0.001)
        span.set_output({"verdict": "affected"})
        trace_id = span.trace_id

    client: Langfuse = tracing._langfuse_client(
        *tracing._langfuse_settings(LANGFUSE_ENV)
    )
    client.flush()
    # Ingestion is asynchronous; the SDK's own docs say 15 to 30 seconds.
    deadline = time.monotonic() + 60
    found: list[Any] = []
    while not found and time.monotonic() < deadline:
        time.sleep(2)
        # A cold server can exceed the SDK's 5 s read timeout on its first query.
        with contextlib.suppress(httpx.TimeoutException):
            found = client.api.observations.get_many(
                trace_id=trace_id, fields="core,basic,io,metadata,model,usage"
            ).data
    assert len(found) == 1, f"trace {trace_id} did not appear"
    record = str(found[0])
    for expected in ("eo1b-integration", "claude-opus-5-5", "item-integration"):
        assert expected in record
    assert "affected" in record
