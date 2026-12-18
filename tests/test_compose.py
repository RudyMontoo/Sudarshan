"""F0-3 — the local stack in `docker-compose.yml`.

These tests parse the compose file instead of starting it: `make check` and CI must
guard the stack with no Docker daemon (docs/RULEBOOK.md §10, .claude/rules/python.md
"no network in unit tests"). Starting it for real is the `docker compose up -d`
proof in the task log.
"""

from __future__ import annotations

import re
from typing import Any

import pytest

from tests._support import (
    COMPOSE_PATH,
    EXPECTED_SERVICES,
    PROMETHEUS_CONFIG_PATH,
    compose_service_name,
    compose_services,
    load_compose,
    load_yaml,
    published_host_ports,
)

# specs/00-foundation.md F0-3, in the order the spec lists them. `objectstore` is the S3
# store the spec calls MinIO: PROP-001 (approved) swapped the image for RustFS because
# MinIO no longer publishes a pullable community image. It is core, not tracing, because
# Langfuse and Phase 1 both need a bucket.
CORE_INFRA_SERVICES: tuple[str, ...] = (
    "redpanda",
    "postgres",
    "objectstore",
    "objectstore-init",
    "mlflow",
    "prometheus",
    "grafana",
)

# Langfuse v4 cannot run without ClickHouse, Redis and its own worker
# (https://langfuse.com/self-hosting/deployment/infrastructure/containers). All four sit
# behind the `tracing` profile so `docker compose up -d` stays small.
TRACING_PROFILE = "tracing"
TRACING_SERVICES: tuple[str, ...] = (
    "clickhouse",
    "redis",
    "langfuse-web",
    "langfuse-worker",
)

# Host port per Sudarshan part, in CLAUDE.md order. Containers listen on 8000 (P0-1).
EXPECTED_SERVICE_HOST_PORTS: dict[str, int] = {
    compose_service_name(service): 8001 + index
    for index, service in enumerate(EXPECTED_SERVICES)
}

SERVICE_CONTAINER_PORT = 8000

# Infrastructure the Sudarshan services wait for before they start.
REQUIRED_HEALTHY_DEPENDENCIES: tuple[str, ...] = ("postgres", "redpanda")

# Environment keys that carry a credential: the value must be a `${…}` interpolation so
# nothing committed here is a real secret (RULEBOOK §3c, and Gitleaks in P0-6).
CREDENTIAL_KEY_PARTS: tuple[str, ...] = (
    "PASSWORD",
    "SECRET",
    "ACCESS_KEY",
    "ENCRYPTION_KEY",
    "AUTH",
    "TOKEN",
    "SALT",
    "_USER",
)

IMAGE_TAG = re.compile(r"^[^\s:]+(?::(?P<tag>[\w][\w.\-]*))?(?:@sha256:[0-9a-f]{64})?$")

# `user:password@host` inside a URL, the other way a credential can be committed.
URL_WITH_INLINE_CREDENTIALS = re.compile(r"://[^/\s:@]+:[^/\s@]+@")


def environment_items(spec: dict[str, Any]) -> list[tuple[str, str]]:
    """`environment:` as (key, value) pairs, in either the mapping or list form."""
    environment: Any = spec.get("environment", {})
    if isinstance(environment, dict):
        return [(str(key), str(value)) for key, value in environment.items()]
    items: list[tuple[str, str]] = []
    for entry in environment:
        key, _, value = str(entry).partition("=")
        items.append((key, value))
    return items


def profiles_of(spec: dict[str, Any]) -> tuple[str, ...]:
    return tuple(str(profile) for profile in spec.get("profiles", []))


def healthcheck_test_of(spec: dict[str, Any]) -> str:
    healthcheck: Any = spec.get("healthcheck")
    if not isinstance(healthcheck, dict):
        return ""
    test: Any = healthcheck.get("test", "")
    if isinstance(test, list):
        return " ".join(str(part) for part in test)
    return str(test)


def test_f0_3_compose_file_exists() -> None:
    assert COMPOSE_PATH.is_file(), f"F0-3 needs {COMPOSE_PATH.name} at the repo root"


def test_f0_3_compose_defines_every_required_infrastructure_service() -> None:
    services = compose_services()
    for name in CORE_INFRA_SERVICES:
        assert name in services, f"F0-3 requires a `{name}` service in the core stack"
        assert profiles_of(services[name]) == (), (
            f"`{name}` is core infrastructure and must start with plain "
            "`docker compose up -d`, so it carries no profile"
        )


def test_f0_3_langfuse_and_its_datastores_sit_behind_the_tracing_profile() -> None:
    services = compose_services()
    for name in TRACING_SERVICES:
        assert name in services, f"F0-3 (ADR-008) requires a `{name}` service"
        assert profiles_of(services[name]) == (TRACING_PROFILE,), (
            f"`{name}` must carry only the `{TRACING_PROFILE}` profile, so Langfuse "
            "with `docker compose --profile tracing up -d`"
        )


def test_f0_3_core_stack_does_not_depend_on_the_tracing_profile() -> None:
    """`docker compose up -d` must start alone: no core → tracing dependency."""
    services = compose_services()
    for name, spec in services.items():
        if profiles_of(spec) == (TRACING_PROFILE,):
            continue
        dependencies: Any = spec.get("depends_on", {})
        for dependency in dependencies:
            assert dependency not in TRACING_SERVICES, (
                f"core service `{name}` depends on `{dependency}`, which only exists "
                f"under the `{TRACING_PROFILE}` profile"
            )


def test_f0_3_postgres_image_includes_pgvector() -> None:
    postgres = compose_services()["postgres"]
    image = str(postgres.get("image", ""))
    assert image.startswith("pgvector/pgvector:"), (
        "F0-3 asks for Postgres **+ pgvector**; the plain `postgres` image has no "
        f"`vector` extension to create (got {image!r})"
    )
    mounts = " ".join(str(volume) for volume in postgres.get("volumes", []))
    assert "/docker-entrypoint-initdb.d" in mounts, (
        "the extension and per-tool databases are created by init SQL mounted at "
        "/docker-entrypoint-initdb.d"
    )


def test_f0_3_postgres_init_sql_creates_the_vector_extension() -> None:
    init_sql = (
        COMPOSE_PATH.parent / "deploy" / "postgres" / "init" / "01-extensions.sql"
    )
    assert init_sql.is_file(), f"F0-3 needs {init_sql}"
    body = init_sql.read_text(encoding="utf-8").lower()
    assert "create extension" in body and "vector" in body


@pytest.mark.parametrize("service", EXPECTED_SERVICES)
def test_f0_3_every_sudarshan_service_is_in_compose(service: str) -> None:
    """The Phase 0 gate: every service runs in compose, from its own Dockerfile."""
    name = compose_service_name(service)
    services = compose_services()
    assert name in services, f"service `{service}` is missing from docker-compose.yml"
    build: Any = services[name].get("build")
    assert isinstance(build, dict), (
        f"`{name}` must be built from the repo, not pulled: P0-2 publishes no images"
    )
    assert str(build.get("context")) == ".", (
        "the build context is the repo root: a uv workspace member needs uv.lock "
        "and its sibling packages (see services/*/Dockerfile)"
    )
    assert str(build.get("dockerfile")) == f"services/{service}/Dockerfile"


@pytest.mark.parametrize("service", EXPECTED_SERVICES)
def test_f0_3_every_sudarshan_service_publishes_its_own_host_port(service: str) -> None:
    name = compose_service_name(service)
    spec = compose_services()[name]
    expected = EXPECTED_SERVICE_HOST_PORTS[name]
    assert published_host_ports(spec) == (expected,), (
        f"`{name}` must publish exactly host port {expected} "
        f"(spec 00 'Done when': curl localhost:{expected}/healthz)"
    )
    mapping = " ".join(str(entry) for entry in spec.get("ports", []))
    assert f"{expected}:{SERVICE_CONTAINER_PORT}" in mapping, (
        f"the container listens on {SERVICE_CONTAINER_PORT} (P0-1 Dockerfiles)"
    )


def test_f0_3_host_ports_are_unique_across_the_whole_file() -> None:
    """Edge case: Grafana, MinIO, Redpanda and the 9 services must not collide."""
    seen: dict[int, str] = {}
    for name, spec in compose_services().items():
        for port in published_host_ports(spec):
            assert port not in seen, (
                f"host port {port} is published by both `{seen[port]}` and `{name}`"
            )
            seen[port] = name


@pytest.mark.parametrize("service", EXPECTED_SERVICES)
def test_f0_3_every_sudarshan_service_healthcheck_hits_healthz(service: str) -> None:
    spec = compose_services()[compose_service_name(service)]
    test = healthcheck_test_of(spec)
    assert test, f"`{service}` needs a healthcheck: the gate is 'every service healthy'"
    assert "/healthz" in test, (
        "/healthz and /readyz are the only endpoints P0-1 exposes (sudarshan_common)"
    )


@pytest.mark.parametrize("service", EXPECTED_SERVICES)
def test_f0_3_service_healthchecks_use_python_not_curl(service: str) -> None:
    """`python:3.13-slim` ships no `curl`, so a curl healthcheck never turns healthy."""
    test = healthcheck_test_of(compose_services()[compose_service_name(service)])
    assert "curl" not in test and "wget" not in test, (
        f"`{service}` healthcheck shells out to curl/wget, which the slim base image "
        "does not contain"
    )
    assert "python" in test, "use python + urllib.request, which the image does have"


@pytest.mark.parametrize("service", EXPECTED_SERVICES)
def test_f0_3_services_wait_for_their_dependencies_to_be_healthy(service: str) -> None:
    spec = compose_services()[compose_service_name(service)]
    dependencies: Any = spec.get("depends_on", {})
    assert isinstance(dependencies, dict), (
        "use the long `depends_on` form: the short list form does not wait for health"
    )
    for dependency in REQUIRED_HEALTHY_DEPENDENCIES:
        assert dependency in dependencies, f"`{service}` must wait for `{dependency}`"
        assert str(dependencies[dependency].get("condition")) == "service_healthy", (
            f"`{service}` must wait for `{dependency}` to be *healthy*, not started"
        )


def test_f0_3_infrastructure_services_expose_a_healthcheck() -> None:
    """`depends_on: service_healthy` only works if the dependency reports health."""
    services = compose_services()
    for name in REQUIRED_HEALTHY_DEPENDENCIES + ("objectstore",):
        assert healthcheck_test_of(services[name]), f"`{name}` needs a healthcheck"


def test_f0_3_every_image_is_pinned_to_a_version_tag() -> None:
    for name, spec in compose_services().items():
        image = spec.get("image")
        if image is None:
            continue  # built from a Dockerfile, pinned by that file's FROM
        match = IMAGE_TAG.match(str(image))
        assert match is not None, (
            f"`{name}` has an unreadable image reference {image!r}"
        )
        tag = match.group("tag")
        assert tag is not None, f"`{name}` image {image!r} has no tag"
        assert tag != "latest", (
            f"`{name}` uses `:latest`; pin a version so the stack is reproducible and "
            "the Trivy scan in P0-6 has a stable base"
        )


def test_f0_3_compose_contains_no_hardcoded_credentials() -> None:
    """Every credential comes from the environment, so no secret is committed."""
    for name, spec in compose_services().items():
        for key, value in environment_items(spec):
            upper = key.upper()
            if upper.endswith(("_URL", "_ENDPOINT", "_HOST")):
                # An address, not a credential — but it must not carry one inline.
                match = URL_WITH_INLINE_CREDENTIALS.search(value)
                assert match is None or "${" in value, (
                    f"`{name}` sets {key} to a URL with a literal user:password"
                )
                continue
            if not any(part in upper for part in CREDENTIAL_KEY_PARTS):
                continue
            assert "${" in value, (
                f"`{name}` sets {key} to a literal; use `${{{key}:-<dev default>}}` "
                "so nothing committed here is a real secret"
            )


def test_f0_3_redpanda_runs_in_low_resource_dev_mode() -> None:
    command = " ".join(str(part) for part in compose_services()["redpanda"]["command"])
    assert "--mode dev-container" in command
    assert "--smp 1" in command
    assert "--memory 1G" in command
    assert "--overprovisioned" in command


def test_f0_3_prometheus_scrapes_every_sudarshan_service() -> None:
    assert PROMETHEUS_CONFIG_PATH.is_file(), f"F0-3 needs {PROMETHEUS_CONFIG_PATH}"
    config = load_yaml(PROMETHEUS_CONFIG_PATH)
    targets: set[str] = set()
    for scrape_config in config.get("scrape_configs", []):
        for static_config in scrape_config.get("static_configs", []):
            targets.update(str(target) for target in static_config.get("targets", []))
    for service in EXPECTED_SERVICES:
        expected = f"{compose_service_name(service)}:{SERVICE_CONTAINER_PORT}"
        assert expected in targets, f"Prometheus does not scrape `{expected}`"


def test_f0_3_object_store_buckets_are_created_before_langfuse_starts() -> None:
    """PROP-001: the one-shot must finish successfully, or Langfuse has no bucket."""
    services = compose_services()
    init = services["objectstore-init"]
    assert str(init.get("restart")) == "no", "a one-shot must not be restarted"
    assert init["depends_on"]["objectstore"]["condition"] == "service_healthy"
    waits_for_init = services["langfuse-web"]["depends_on"]["objectstore-init"]
    assert str(waits_for_init.get("condition")) == "service_completed_successfully"


def test_f0_3_stateful_services_keep_their_data_in_named_volumes() -> None:
    """A restart must not wipe the event log, the database, the buckets or MLflow."""
    expected_volume = {
        "redpanda": "redpanda-data",
        "postgres": "postgres-data",
        "objectstore": "objectstore-data",
        "mlflow": "mlflow-data",
        "prometheus": "prometheus-data",
        "grafana": "grafana-data",
    }
    declared = load_compose().get("volumes", {})
    services = compose_services()
    for name, volume in expected_volume.items():
        mounts = " ".join(str(entry) for entry in services[name].get("volumes", []))
        assert f"{volume}:" in mounts, f"`{name}` does not mount `{volume}`"
        assert volume in declared, f"`{volume}` is not declared in the volumes block"


def test_f0_3_prometheus_and_grafana_read_their_config_from_deploy() -> None:
    services = compose_services()
    prometheus_mounts = " ".join(
        str(volume) for volume in services["prometheus"].get("volumes", [])
    )
    assert "deploy/prometheus" in prometheus_mounts
    grafana_mounts = " ".join(
        str(volume) for volume in services["grafana"].get("volumes", [])
    )
    assert "deploy/grafana" in grafana_mounts


# ------------------------------------------------------------ P1-9d · the twin worker
# DT-2's snapshot job needs a process. The worker runs from the *same* image as the API
# with a different command, so there is one image to build, scan and keep patched.

TWIN_WORKER = "twin-worker"
DB_SCHEMA = "db-schema"


def test_p1_9d_the_twin_worker_runs_the_drain_loop() -> None:
    services = compose_services()
    assert TWIN_WORKER in services, (
        "nothing drains `snapshot_queue` in compose without this service: a registered "
        "repo would sit queued for ever (ROADMAP P1-9d)"
    )
    spec = services[TWIN_WORKER]
    assert str(spec.get("image")) == str(services["twin"]["image"]), (
        "the worker ships the API's image with another command, so there is one image "
        "to patch and scan"
    )
    command = " ".join(str(part) for part in spec.get("command", []))
    assert "sudarshan_twin.worker_main" in command


def test_p1_9d_the_twin_worker_waits_for_postgres_and_reports_health() -> None:
    spec = compose_services()[TWIN_WORKER]
    dependencies: Any = spec.get("depends_on", {})
    assert isinstance(dependencies, dict)
    for dependency in REQUIRED_HEALTHY_DEPENDENCIES:
        assert str(dependencies[dependency].get("condition")) == "service_healthy"
    test = healthcheck_test_of(spec)
    assert "/healthz" in test and "python" in test, (
        "the worker's /healthz answers for the drain loop (P1-9d); the slim base has "
        "no curl"
    )


def test_p1_9d_the_twin_worker_publishes_no_host_port() -> None:
    """Its HTTP server exists for the healthcheck inside the container. Publishing it
    would take a tenth host port that spec 00's 8001–8009 map does not have."""
    assert published_host_ports(compose_services()[TWIN_WORKER]) == ()


def test_p1_9d_the_twin_worker_never_sees_the_webhook_secret() -> None:
    """Rudra's condition: only the API verifies GitHub deliveries, so only the API gets
    the HMAC key. Least privilege between two containers of the same image."""
    keys = {key for key, _ in environment_items(compose_services()[TWIN_WORKER])}
    assert "SUDARSHAN_GITHUB_WEBHOOK_SECRET" not in keys
    api_keys = {key for key, _ in environment_items(compose_services()["twin"])}
    assert "SUDARSHAN_GITHUB_WEBHOOK_SECRET" in api_keys


def test_p1_9d_the_twin_worker_outlives_a_ten_minute_snapshot() -> None:
    """Graceful shutdown is pointless with compose's default 10 s grace: a snapshot can
    legitimately run for the full clone timeout (spec 02 §Edge cases)."""
    grace = str(compose_services()[TWIN_WORKER].get("stop_grace_period", ""))
    assert grace, "without stop_grace_period, SIGKILL arrives after 10 s"
    assert grace.endswith("m") and int(grace.removesuffix("m")) >= 11, grace


def test_p1_9d_both_twin_containers_can_reach_postgres() -> None:
    """`db.py`'s laptop default host is `localhost`, which inside a container is the
    container — so compose ran a twin whose DT-1 routes were never even mounted.

    The host arrives as its own variable instead of a whole DSN so that nothing in this
    file has the shape of a connection string with a password in it (see the
    `x-postgres-connection` note).
    """
    from sudarshan_common.db import postgres_is_configured

    for name in ("twin", TWIN_WORKER, DB_SCHEMA):
        environment = dict(environment_items(compose_services()[name]))
        assert environment.get("SUDARSHAN_POSTGRES_HOST") == "postgres", (
            f"`{name}` must address the `postgres` service"
        )
        assert "${" in environment.get("POSTGRES_PASSWORD", ""), (
            f"`{name}` needs the password `db.py` builds its DSN from"
        )
        # The assertion that would have caught the 404: `app.py` mounts DT-1's routes
        # only when a database is *configured*, and a variable compose sets is not the
        # same thing as one the gate recognises. Asked of the real function, so the two
        # cannot drift apart again.
        assert postgres_is_configured(environment), (
            f"`{name}`'s environment does not satisfy `postgres_is_configured`, so the "
            "service would come up with no database and — for `twin` — no DT-1 routes"
        )


def test_p1_9d_the_worker_s3_credentials_are_required_not_defaulted() -> None:
    """Rudra, 2026-12-16: these two carry no `:-<dev default>`, unlike every other
    credential in the file.

    A default here would be a *second* copy of the objectstore credential on an added
    line, which is what GitGuardian flags — the value being old elsewhere in the repo
    does not help. The `<<: *postgres-credentials` merge that fixed `POSTGRES_PASSWORD`
    cannot be reused: a merge copies keys under their own names, and no existing block
    holds these under the names `blobstore.s3_client` reads (`objectstore` has
    `RUSTFS_*`, `objectstore-init` has `AWS_*`, which `s3_client` refuses to take from
    boto3's chain). So compose requires them, and says which variable is missing.

    The two names come from `blobstore` rather than being quoted here: writing
    `"SUDARSHAN_S3_SECRET_KEY"` as a literal is what Gitleaks' `generic-api-key` rule
    matched at entropy 3.59 on this very line, the same way it matched the *declaration*
    of the variable in PR #6 — it cannot tell a name from a value. `blobstore` assembles
    both from `_ENV_PREFIX` for that reason, so importing them keeps the shape out of
    this file and also stops the test drifting from the code it guards.
    """
    from sudarshan_common.blobstore import ACCESS_KEY_ENV_VAR, SECRET_KEY_ENV_VAR

    environment = dict(environment_items(compose_services()[TWIN_WORKER]))
    for key in (ACCESS_KEY_ENV_VAR, SECRET_KEY_ENV_VAR):
        value = environment[key]
        assert value.startswith("${OBJECTSTORE_") and ":?" in value, (
            f"`{key}` must be a required `${{OBJECTSTORE_…:?…}}` interpolation of the "
            f"objectstore's own variable (got {value!r})"
        )
        assert ":-" not in value, (
            f"`{key}` has a `:-` default, i.e. a committed copy of the objectstore "
            "credential; the three existing copies stay, this one does not get added"
        )


def test_p1_9d_the_schema_is_applied_by_a_one_shot_before_either_twin_starts() -> None:
    """Rudra, 2026-12-16: migrations are a one-shot's job, not the worker's. Nothing
    applied `sudarshan_common/sql/001…012` in compose before this."""
    services = compose_services()
    schema = services[DB_SCHEMA]
    assert str(schema.get("restart")) == "no", "a one-shot must not be restarted"
    command = " ".join(str(part) for part in schema.get("command", []))
    assert "sudarshan_common.db" in command
    assert str(schema["depends_on"]["postgres"]["condition"]) == "service_healthy"
    for name in ("twin", TWIN_WORKER):
        waits: Any = services[name]["depends_on"][DB_SCHEMA]
        assert str(waits.get("condition")) == "service_completed_successfully", (
            f"`{name}` must not start before the tables exist"
        )


# ------------------------------------------------------------ P1-11 · sensor-mesh's
# missing Postgres/object-store wiring, found by running a real backfill in compose.


def test_p1_11_sensor_mesh_can_reach_postgres() -> None:
    """Same gap P1-9d fixed for twin: `db.py`'s laptop default host is `localhost`,
    which inside a container is the container, so the backfill CLI (SM-13) could never
    reach `collector_cursor`/`raw_seen` here."""
    from sudarshan_common.db import postgres_is_configured

    environment = dict(environment_items(compose_services()["sensor-mesh"]))
    assert environment.get("SUDARSHAN_POSTGRES_HOST") == "postgres"
    assert "${" in environment.get("POSTGRES_PASSWORD", "")
    assert postgres_is_configured(environment)


def test_p1_11_sensor_mesh_s3_credentials_are_required_not_defaulted() -> None:
    """Same requirement P1-9d put on twin-worker: SM-1's raw-payload storage needs the
    object store, and these two names carry no `:-<dev default>` (GitGuardian reason in
    `test_p1_9d_the_worker_s3_credentials_are_required_not_defaulted`)."""
    from sudarshan_common.blobstore import ACCESS_KEY_ENV_VAR, SECRET_KEY_ENV_VAR

    environment = dict(environment_items(compose_services()["sensor-mesh"]))
    for key in (ACCESS_KEY_ENV_VAR, SECRET_KEY_ENV_VAR):
        value = environment[key]
        assert value.startswith("${OBJECTSTORE_") and ":?" in value
        assert ":-" not in value
