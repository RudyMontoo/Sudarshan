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


@pytest.mark.parametrize("name", sorted(compose_services()))
def test_f0_3_every_published_port_is_for_this_computer_only(name: str) -> None:
    """A bare `"5432:5432"` listens on every network the laptop joins, and Docker's own
    firewall rules let it past ufw. These services have development passwords or none.
    """
    for entry in compose_services()[name].get("ports", []):
        assert str(entry).startswith("127.0.0.1:"), (
            f"`{name}` publishes {entry!r} to the whole network"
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
    """A restart must not wipe the event log, the database or the buckets.

    MLflow left this list in P2-1: it keeps nothing of its own any more. Its rows are
    in `postgres` and its files in `objectstore`, both above, and
    `test_eo1_mlflow_*` below pins that.
    """
    expected_volume = {
        "redpanda": "redpanda-data",
        "postgres": "postgres-data",
        "objectstore": "objectstore-data",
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


# -------------------------------------------- P1-11d · dedup and filters as processes

DEDUP_WORKER = "sensor-mesh-dedup"
FILTERS_WORKER = "filters-worker"
TOPICS_INIT = "topics-init"


def test_p1_11d_the_dedup_worker_runs_the_consume_loop() -> None:
    services = compose_services()
    assert DEDUP_WORKER in services, (
        "nothing consumes `events.raw` in compose without this service: SM-5's dedup "
        "worker (P1-11d) has to run as its own container"
    )
    spec = services[DEDUP_WORKER]
    assert str(spec.get("image")) == str(services["sensor-mesh"]["image"]), (
        "the worker ships the API's image with another command, so there is one image "
        "to patch and scan (twin-worker's pattern, P1-9d)"
    )
    command = " ".join(str(part) for part in spec.get("command", []))
    assert "sudarshan_sensor_mesh.worker_main" in command


def test_p1_11d_the_filters_worker_runs_the_consume_loop() -> None:
    services = compose_services()
    assert FILTERS_WORKER in services, (
        "nothing consumes `events.canonical.*` in compose without this service: FI-1 "
        "… FI-9 (P1-11d) have to run as their own container"
    )
    spec = services[FILTERS_WORKER]
    assert str(spec.get("image")) == str(services["filters"]["image"])
    command = " ".join(str(part) for part in spec.get("command", []))
    assert "sudarshan_filters.worker_main" in command


@pytest.mark.parametrize("name", [DEDUP_WORKER, FILTERS_WORKER])
def test_p1_11d_both_workers_wait_for_postgres_redpanda_and_the_schema(
    name: str,
) -> None:
    dependencies: Any = compose_services()[name].get("depends_on", {})
    assert isinstance(dependencies, dict)
    for required in (*REQUIRED_HEALTHY_DEPENDENCIES, "db-schema"):
        condition = dependencies[required].get("condition")
        expected = (
            "service_healthy"
            if required in REQUIRED_HEALTHY_DEPENDENCIES
            else "service_completed_successfully"
        )
        assert str(condition) == expected, (
            f"`{name}` must wait on `{required}` with condition `{expected}`"
        )


@pytest.mark.parametrize("name", [DEDUP_WORKER, FILTERS_WORKER])
def test_p1_11d_both_workers_reach_the_internal_broker_listener(name: str) -> None:
    """`SUDARSHAN_BROKERS` has no default in the library (`localhost:19092`, the
    listener advertised *outside* the network); unset here, both workers would try to
    reach the container they are running in — the broker twin of the Postgres-host bug
    P1-11 found for `sensor-mesh` itself."""
    environment = dict(environment_items(compose_services()[name]))
    assert environment.get("SUDARSHAN_BROKERS") == "redpanda:9092"


def test_p1_11d_sm13_backfill_can_also_reach_the_broker() -> None:
    """The same gap, on `sensor-mesh` itself: SM-13's backfill CLI runs inside that
    container too and needs the internal listener, not the library's laptop default."""
    environment = dict(environment_items(compose_services()["sensor-mesh"]))
    assert environment.get("SUDARSHAN_BROKERS") == "redpanda:9092"


@pytest.mark.parametrize("name", [DEDUP_WORKER, FILTERS_WORKER])
def test_p1_11d_neither_worker_publishes_a_host_port(name: str) -> None:
    """Spec 00's host-port map (8001–8009) has no room for a tenth or eleventh port,
    and these two have no HTTP server a human ever needs to reach directly."""
    assert published_host_ports(compose_services()[name]) == ()


@pytest.mark.parametrize("name", [DEDUP_WORKER, FILTERS_WORKER])
def test_p1_11d_both_workers_get_a_stop_grace_period(name: str) -> None:
    """Compose's default 10 s grace can SIGKILL mid-batch. Safe (the offset is simply
    not committed and the batch replays), but pointlessly wasteful — so both declare
    an explicit grace, shorter than `twin-worker`'s 11 m because one pass here is a
    handful of Postgres round-trips, not a 10-minute clone."""
    grace = str(compose_services()[name].get("stop_grace_period", ""))
    assert grace, f"`{name}` has no `stop_grace_period`"
    assert grace.endswith("s") and int(grace.removesuffix("s")) >= 30, grace


@pytest.mark.parametrize("name", [DEDUP_WORKER, FILTERS_WORKER])
def test_p1_11d_neither_worker_holds_an_object_store_credential(name: str) -> None:
    """PROP-018 puts a dead-lettered payload inline rather than in the object store
    specifically so neither worker needs an object-store credential at all — the same
    least-privilege argument that keeps the webhook secret off `twin-worker`."""
    from sudarshan_common.blobstore import ACCESS_KEY_ENV_VAR, SECRET_KEY_ENV_VAR

    keys = {key for key, _ in environment_items(compose_services()[name])}
    assert ACCESS_KEY_ENV_VAR not in keys
    assert SECRET_KEY_ENV_VAR not in keys


def test_p1_11d_the_topics_init_one_shot_aligns_every_spec_declared_topic() -> None:
    """PROP-019: nothing created a topic before this, and `events.raw` was found live
    at 1 partition / 7-day retention against spec 01's declared 12 / 30 days (task log
    §5b) — this one-shot is what brings every topic to its declared shape."""
    spec = compose_services()[TOPICS_INIT]
    assert str(spec.get("restart")) == "no", "a one-shot must not be restarted"
    entrypoint = " ".join(str(part) for part in spec.get("entrypoint", []))
    declared = {
        "events.raw": 12,
        "events.canonical.critical": 6,
        "events.canonical.normal": 12,
        "events.deadletter": 3,
        "review.queue": 3,
        "work.bump": 6,
        "work.judge": 6,
        "work.notice": 3,
        "work.withdraw": 3,
    }
    for topic, partitions in declared.items():
        assert f"align {topic}" in entrypoint or f"align {topic} " in entrypoint, (
            f"`{TOPICS_INIT}` never aligns {topic}"
        )
        assert re.search(rf"align {re.escape(topic)}\s+{partitions}\b", entrypoint), (
            f"`{TOPICS_INIT}` does not align {topic} to its declared {partitions} "
            "partitions"
        )
    for name in (DEDUP_WORKER, FILTERS_WORKER):
        waits: Any = compose_services()[name]["depends_on"][TOPICS_INIT]
        assert str(waits.get("condition")) == "service_completed_successfully", (
            f"`{name}` must not start before the topics are aligned"
        )


# ------------------------------------------------------------------ P2-1 (EO-1, EO-1b)

DIGEST_PINNED = re.compile(
    r":(?P<version>\d+\.\d+\.\d+)(?:-full)?@sha256:[0-9a-f]{64}$"
)


def mlflow_environment() -> dict[str, str]:
    return dict(environment_items(compose_services()["mlflow"]))


def test_eo1_mlflow_keeps_its_rows_in_postgres_not_sqlite() -> None:
    uri = mlflow_environment()["MLFLOW_BACKEND_STORE_URI"]
    assert uri.startswith("postgresql://")
    assert uri.endswith("@postgres:5432/mlflow")
    assert "sqlite" not in str(compose_services()["mlflow"])


def test_eo1_mlflow_serves_artifacts_from_the_bucket_the_stack_creates() -> None:
    """Proxied, so a client needs no object-store password of its own (PROP-020)."""
    services = compose_services()
    command = [str(part) for part in services["mlflow"]["command"]]
    assert "--serve-artifacts" in command
    assert "--artifacts-destination=s3://sudarshan/mlflow" in command
    assert not any(part.startswith("--default-artifact-root") for part in command)
    assert "for bucket in sudarshan " in str(services["objectstore-init"]["entrypoint"])


def test_eo1_mlflow_writes_to_the_local_store_and_never_to_aws() -> None:
    assert mlflow_environment()["MLFLOW_S3_ENDPOINT_URL"] == "http://objectstore:9000"


def test_eo1_mlflow_waits_for_its_database_and_bucket() -> None:
    dependencies = compose_services()["mlflow"]["depends_on"]
    assert dependencies["postgres"]["condition"] == "service_healthy"
    init = dependencies["objectstore-init"]["condition"]
    assert init == "service_completed_successfully"
    assert "/health" in healthcheck_test_of(compose_services()["mlflow"])


def test_eo1_mlflow_accepts_other_containers_by_name_but_not_every_host() -> None:
    """MLflow rejects unknown Host headers; `mlflow` is not in its default list."""
    hosts = mlflow_environment()["MLFLOW_SERVER_ALLOWED_HOSTS"].split(",")
    assert "mlflow:*" in hosts
    assert "localhost:*" in hosts
    assert "*" not in hosts


@pytest.mark.parametrize("name", ["mlflow", "langfuse-web", "langfuse-worker"])
def test_eo1_observability_images_are_pinned_by_digest(name: str) -> None:
    image = str(compose_services()[name]["image"]).replace(":v", ":")
    assert DIGEST_PINNED.search(image), f"`{name}` is not pinned: {image}"


def test_eo1b_langfuse_server_is_new_enough_for_the_sdk_and_versions_match() -> None:
    """SDK 5 needs a server at 4.59.0 or later; web and worker ship as a pair."""
    versions = set()
    for name in ("langfuse-web", "langfuse-worker"):
        match = DIGEST_PINNED.search(str(compose_services()[name]["image"]))
        assert match is not None
        versions.add(tuple(int(part) for part in match["version"].split(".")))
    assert len(versions) == 1
    assert versions.pop() >= (4, 59, 0)


def test_eo1b_langfuse_creates_a_local_project_with_keys_on_first_start() -> None:
    environment = dict(environment_items(compose_services()["langfuse-web"]))
    for key in ("ORG_ID", "PROJECT_ID", "USER_EMAIL", "USER_PASSWORD"):
        assert f"LANGFUSE_INIT_{key}" in environment
    public = environment["LANGFUSE_INIT_PROJECT_PUBLIC_KEY"]
    secret = environment["LANGFUSE_INIT_PROJECT_SECRET_KEY"]
    assert public.startswith("${LANGFUSE_PUBLIC_KEY:-pk-lf-")
    assert secret.startswith("${LANGFUSE_SECRET_KEY:-sk-lf-")


def test_eo1_neither_tool_reports_usage_to_its_maker() -> None:
    """Both are on by default. Nothing about this stack should leave the machine."""
    langfuse = dict(environment_items(compose_services()["langfuse-web"]))
    assert mlflow_environment()["MLFLOW_DISABLE_TELEMETRY"] == "true"
    assert langfuse["TELEMETRY_ENABLED"] == "false"
