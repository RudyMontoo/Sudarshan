# Small decisions inside the specs

Format: `YYYY-MM-DD · TASK-ID · decision · reason`

2026-12-05 · P0-1 · distribution `encore-<part>`, module `encore_<part>`, folder `<part>` · folder map is frozen; the `encore_` prefix matches `encore_common` and stops generic module names (`context`, `filters`, `ops`, `shield`) colliding in site-packages
2026-12-05 · P0-1 · `/healthz` + `/readyz` implemented once in `encore_common.service.create_app` · avoids the nine-way copy-paste RULEBOOK §4.9 rejects, and makes every service exercise the `{ workspace = true }` dependency edge
2026-12-05 · P0-1 · `src/` layout for all members, workspace root virtual (`[tool.uv] package = false`) · a green pytest then proves the package installed, not that a directory was importable
2026-12-05 · P0-1 · `/readyz` returns ready unconditionally in Phase 0 · no service has a dependency to check yet; each part tightens it when it gains one (Redpanda P0-4, Postgres P1-7)
2026-12-05 · P0-1 · containers listen on 8000, no host port map · the port map belongs to `docker-compose.yml` (P0-2)
2026-12-05 · P0-1 · Dockerfile build context is the repo root · a workspace member needs `uv.lock` and its sibling packages for `uv sync --locked`
2026-12-05 · P0-1 · ruff/mypy exclude `sim`, `docs`, `specs`, `evals`, `*.md` with `force-exclude = true` · they are frozen (RULEBOOK §2); the PostToolUse formatter hook had already reformatted 12 of them, and `force-exclude` is what stops a tool pointed at an explicit path
2026-12-05 · P0-1 · minimal `[tool.ruff]` / `[tool.mypy]` / `[tool.pytest.ini_options]` in the root `pyproject.toml` · P0-1 needs some config to run the checks at all; P0-3 (F0-4) owns the full version

2026-12-05 · P0-2 · host ports: services 8001–8009 in the CLAUDE.md part order, Redpanda external listeners 19092/18081/18082/19644, Grafana 3001 · the spec says `localhost:<port>` without fixing numbers, and Grafana moves off 3000 so Langfuse can keep its documented port
2026-12-05 · P0-2 · Langfuse + its required ClickHouse, Redis and worker sit behind the compose profile `tracing` · Langfuse v4 cannot start without them (verified in its own docs), while ADR-008 names only Langfuse; no ENCORE code talks to ClickHouse or Redis, so they are Langfuse-internal infrastructure, and the profile keeps the everyday laptop stack to the core 8 containers
2026-12-05 · P0-2 · service healthchecks use `python -c "import urllib.request; …"`, not curl · the `python:3.13-slim` base image from P0-1 ships no curl, so a curl probe would report every service unhealthy forever
2026-12-05 · P0-2 · every image pinned to a verified version tag, no `:latest` · reproducible stack and a stable base for the Trivy scan in P0-6; all 7 tags I first wrote from memory were wrong or stale, so each one was checked against its registry
2026-12-05 · P0-2 · MLflow runs on SQLite with a `mlflow-data` volume, not Postgres + object storage · `ghcr.io/mlflow/mlflow:v3.8.1` ships neither `psycopg2` nor `boto3` (verified); F0-3 only requires MLflow in compose, and EO-1's Postgres backend + S3 artifacts belong to P2-1, which can add the drivers in a thin image
2026-12-05 · P0-2 · object store is RustFS (`objectstore`), bucket bootstrap by a one-shot `amazon/aws-cli` container using `head-bucket || mb` · PROP-001 approved; `head-bucket || mb` is idempotent without swallowing a real failure the way `mb --ignore-existing` would

2026-12-06 · P0-3 · every Makefile target is `.PHONY`, and `deploy` must be · `deploy/` is a real directory, so Make treats the name as an up-to-date file target and `make deploy` would print "'deploy' is up to date" and exit 0; the failing-tests-first run caught it, because the dry-run test passed before the Makefile existed
2026-12-06 · P0-3 · `eval`, `kind-up`, `deploy` exist now but exit non-zero naming P2-2 / P3-1 · F0-4 lists all six target names, and a target that prints "not implemented" and exits 0 is the silent fallback RULEBOOK §4.9 rejects; Rudra chose this over omitting them
2026-12-06 · P0-3 · `make check` order is lint → typecheck → test · cheapest and most localised failure first, and the Stop hook reruns it on every session end
2026-12-06 · P0-3 · `make check` is kept free of docker/kind/kubectl/helm/terraform, with a test per command · the Stop hook runs it unattended, where an infrastructure call would both hang and bypass the §3b permission ask
2026-12-06 · P0-3 · F0-4 tests assert against `make --dry-run`, not the Makefile's text, and the "every service has a test" edge case runs off `pytest --collect-only` · tests what the command will do rather than how the file is spelled, and asserts about tests that are really collected instead of a grep hit
2026-12-06 · P0-3 · ruff rule set and mypy strictness left exactly as P0-1 set them · P0-3 owns the build entrypoint; widening the bar would churn `libs/` and `services/` under a requirement that does not ask for it
2026-12-06 · P0-3 · `addopts = ["-ra", "--strict-markers", "--strict-config"]` · `-ra` shows every failure reason without a rerun; the strict flags turn a typo'd marker or unknown config key into an error instead of a test that looks registered and never runs

2026-12-06 · P0-4 · the idempotency key comes from the decoded payload via a caller-supplied `key_of`, not from the Kafka message key · `events.raw` is keyed by subject (SM-3), so many distinct reports share one key; deduplicating on it would silently drop real advisories, and the specs' own units are SM-4's `(source, source_id, content_hash)` and SM-8's `(id, version)`
2026-12-06 · P0-4 · the guarantee is at-least-once delivery with dedupe of *completed* handling, not once-only effects · a handler that finishes its side effect and dies before `store.mark` repeats that effect on replay; closing that window needs the side effect and the mark in one Postgres transaction (P1). The "crashed between mark and commit, so it skips" path additionally needs a durable store: `InMemoryProcessedKeyStore` loses every mark on exit (Rudra's correction, 2026-12-06)
2026-12-06 · P0-4 · order is handle → mark → commit, with `enable.auto.commit` off · auto-commit advances offsets on a timer whether or not the handler succeeded, which loses messages outright
2026-12-06 · P0-4 · a message skipped as a duplicate is still committed · returning early without advancing the offset would stall the partition on that duplicate forever
2026-12-06 · P0-4 · the real client is reached only through `MessageLike`/`ProducerLike`/`ConsumerLike` Protocols, pinned to it by a `TYPE_CHECKING` assignment mypy --strict checks · unit tests then need no broker (`.claude/rules/python.md`), and Protocol drift from the client is a type error; proven to fail by assigning the raw `Consumer`, which lacks `commit_message`
2026-12-06 · P0-4 · `MessageT` is invariant · the message type is both a `poll` return and a `commit_message` parameter, so it can be neither co- nor contravariant
2026-12-06 · P0-4 · a thin `ConfluentConsumer` adapter wraps the real consumer · `Consumer.commit` is a six-way overload keyed on `asynchronous` that no single Protocol method can express (parameter types are contravariant), and `poll` can return a message carrying an error rather than a payload, which would otherwise be decoded as data; `_PARTITION_EOF` becomes `None`, any other error raises
2026-12-06 · P0-4 · `eventlog.py` creates no topics and does no dead-lettering · only the five `specs/01-sensor-mesh.md` topics define partitions and retention, so inventing them for `work.*`/`feedback.*` would guess at a frozen interface; routing an invalid payload to `events.deadletter` is SM-4 policy, owned by the Sensor Mesh in P1-1
2026-12-06 · P0-4 · `Topic` is a `StrEnum` rather than plain strings · Redpanda auto-creates a mistyped topic and the message vanishes into it, so an enum turns silent data loss into a `ValueError` at the call site
2026-12-06 · P0-4 · `SUDARSHAN_BROKERS`, default `localhost:19092`, and compose is not wired to it yet · the default is the external listener compose advertises, so a laptop script works unconfigured; nothing connects to the broker until P1-1, so adding the env var to the frozen `docker-compose.yml` now would be an edit with no caller
2026-12-06 · P0-4 · `confluent-kafka` 2.16.2 needs no mypy override · it ships `py.typed` and an 869-line `cimpl.pyi`, so the `ignore_missing_imports` loosening flagged as a risk when the client was chosen turned out to be unnecessary

2026-12-06 · P0-5 · field optionality follows `docs/EVENT_MODEL.md` literally: a documented default is optional, a bare `X | None` is required-but-nullable · verified that is Pydantic's real behaviour before relying on it; inventing defaults would change the `required` list of the exported JSON schema, which is frozen (RULEBOOK §2), so a collector must pass `cvss=None` rather than omit it
2026-12-06 · P0-5 · `trust` bounded `ge=0, le=1`; `cvss` and `epss` left unbounded · `EVENT_MODEL` writes `trust: float  # 0..1` explicitly and SM-6's `1 − Π(1 − t_i)` cannot leave that range, while no range is stated for the other two — encoding domain knowledge (CVSS 0..10, EPSS 0..1) into a frozen schema would be a guess; raised as an open question instead
2026-12-06 · P0-5 · `lane`, `ecosystem`, `change` and `status` stay `Literal`, while `Severity` and `EventType` are `StrEnum` · `EVENT_MODEL` writes them that way, and an enum renders as a `$ref` to a definition instead of an inline `enum`, which would change the frozen exported schema
2026-12-06 · P0-5 · only the two top-level messages get a schema file · `EventType`, `Severity` and the Subject union appear inside both as `$defs`, so separate files would put one definition in two places that could disagree
2026-12-06 · P0-5 · exported schema text is `json.dumps(indent=2, sort_keys=True)` + trailing newline · sorted keys make the committed artefact diffable, which is what makes the F0-8 staleness test give a useful failure instead of "files differ"
2026-12-06 · P0-5 · `SCHEMA_DIR` is derived from `__file__` and only resolves in a source checkout; `schemas/` is not package data · it exists only to regenerate the committed files, and runtime validation uses the models, not the JSON; F0-8 and `.claude/rules/python.md` both put the folder beside `pyproject.toml` rather than under `src/`
2026-12-06 · P0-5 · an unimplemented tracing backend raises `TracingBackendNotAvailableError` naming P2-1, and unset `SUDARSHAN_TRACING` means `langfuse` so it raises too · ADR-008 requires every Claude call to be traceable and RULEBOOK §9 lists what each must record, so degrading to `off` would type-check while violating the decision; same "fail loudly, name the task" pattern Rudra approved for the Makefile in P0-3
2026-12-06 · P0-5 · `OffSpan.trace_id` is a real uuid4 rather than `""` · callers put the id in logs and on delivered suggestions, so a constant would make those records collide; it resolves in no backend, which is the honest consequence of tracing being off
2026-12-06 · P0-5 · dropped a `span_attributes()` helper before committing · it listed the RULEBOOK §9 attributes for P2-1 to reuse, but F0-9 does not ask for it and nothing called it, and RULEBOOK §4.9 rejects dead surface
2026-12-06 · P0-5 · `llm_span` gained a keyword-only `env` parameter for tests · additive and keyword-only, so the frozen ADR-008 signature is unchanged for callers; a test asserts the four ADR-008 parameters are still keyword-only with no defaults

2026-12-06 · P0-6 · every third-party action pinned to a 40-char commit SHA with the tag in a trailing comment, enforced by a test · `docs/THREAT_MODEL.md` LLM03 asks for pinned deps, and whoever can move a tag controls what runs against this repo's token; `setup-uv`'s own README uses the same convention
2026-12-06 · P0-6 · `anthropics/claude-code-security-review` pinned to a `main` commit (`0c6a49f…`, 2026-02-11) · the repo publishes no version tags at all (verified: tags list is `[]`), and `@main` is least acceptable on the one job holding an API key
2026-12-06 · P0-6 · "trusted authors" = non-fork head repo AND author_association in OWNER/MEMBER/COLLABORATOR · a fork `pull_request` gets no secrets anyway, so the fork check is what protects the key; the association check keeps the PR's check list honest instead of showing a red job nobody can fix
2026-12-06 · P0-6 · the no-API-key skip is a step-level `if: env.CLAUDE_API_KEY != ''` fed by job-level `env`, plus a second step emitting a `::notice::` · the `secrets` context is not available in a job-level `if` (verified in GitHub's context-availability table), and a silent no-op must not be mistakable for a passing review
2026-12-06 · P0-6 · Trivy fails on fixable CRITICAL/HIGH only (`ignore-unfixed: "true"`, `exit-code: 1`) · one unfixable CVE in `python:3.13-slim` would otherwise wedge every merge until the base image catches up, which is how a security gate gets switched off; unfixable findings still print. Deliberately weaker than possible — revisit in P5-1
2026-12-06 · P0-6 · Trivy matrix is asserted equal to `EXPECTED_SERVICES`, with `fail-fast: false` · F0-6 says "each service image", so a tenth service added without a scan must fail `make check`, and one bad image must not hide the other eight
2026-12-06 · P0-6 · CI pins uv to `0.11.6`, the same version the Dockerfiles pin, with a test reading it out of the Dockerfile · if CI and the images resolve different uv versions then "it passed in CI" says nothing about the image
2026-12-06 · P0-6 · CI installs with `uv sync --locked`, and all four workflows also run on pushes to `main`, each with `concurrency` + `cancel-in-progress` · `--locked` stops a dependency reaching main without its lockfile pin; running on main surfaces a broken gate at merge time; cancelling supersedes a force-push's own earlier run instead of paying for both
2026-12-06 · P0-6 · the API key secret is named `ANTHROPIC_API_KEY`, and `claude-model` is left unset · no spec defines a secret name (the action's input is `claude-api-key` and its README example says `CLAUDE_API_KEY`); the action's default model is date-suffixed `claude-opus-4-1-20250805`, which CLAUDE.md's model rule governs for our code but not for a third-party action's default, so stretching the rule either way was avoided and raised as an open question
2026-12-06 · P0-6 · workflow tests were written after the YAML, against RULEBOOK §4.7, and mitigated by mutating the workflows to prove three key tests fail · recorded rather than hidden; the mutations un-pinned an action, dropped a service from the Trivy matrix and widened the trusted-author list, and each was caught

2026-12-06 · P0-6-CI · service images became multi-stage so neither `uv` nor `pip` ships at runtime · 17 of the 24 fixable CRITICAL/HIGH findings came from build tools in the runtime image — `uv`/`uvx` vendor the `zip`, `quinn-proto` and `rustls-webpki` crates, and `pip` vendors `msgpack`/`urllib3`/`setuptools`; `docs/THREAT_MODEL.md:58` already asked for multi-stage images, and upgrading uv instead would have fixed today's crates while leaving the same exposure next month
2026-12-06 · P0-6-CI · `zip` was a Rust crate statically linked into `uv`, not a Debian package · `python:3.13-slim` ships no `zip`/`unzip` at all (`dpkg-query` confirmed), so the obvious reading of the CVE title would have produced an `apt-get` change that fixed nothing; check what a package *is* before acting on a CVE's name
2026-12-06 · P0-6-CI · builder runs `uv sync --locked --no-dev --no-editable` · editable installs leave `.pth` files pointing at `/app/libs` and `/app/services`, which would force the runtime stage to ship the source tree; `--no-editable` puts real copies in the venv so the runtime stage copies only `/app/.venv`
2026-12-06 · P0-6-CI · base pinned by digest AND `apt-get upgrade`d · the digest alone freezes the CVEs that went red, the upgrade alone leaves the starting point floating; accepted cost is that the layer's contents depend on build date, so two builds of one commit can differ
2026-12-06 · P0-6-CI · the digest is written out in both `FROM` lines rather than hidden behind an `ARG` · `tests/services/test_health.py` asserts every `FROM` contains `-slim`, and an `ARG`-indirected base would have failed it; changing that test to fit the Dockerfile would have been loosening a guardrail to suit the code
2026-12-06 · P0-6-CI · pip removal asks Python for its own site-packages path and ends with `! python -c "import pip"` · hardcoding `/usr/local/lib/python3.13/` would silently skip the removal after a base-image Python bump, and the guard makes the build fail rather than ship pip
2026-12-06 · P0-6-CI · the Trivy gate was not touched — every finding fixed at source · no `.trivyignore`, no severity change, no `exit-code: 0`, `ignore-unfixed` exactly as P0-6 set it
2026-12-06 · P0-6-CI · local scanning used `docker save` + `trivy --input` instead of mounting `/var/run/docker.sock` · the scanner container gets a tarball rather than control of the Docker daemon

2026-12-08 · P0-7 · `block_git_writes.sh` decides on the subcommand **and its arguments**, in `python3` rather than one `grep -E` · the five mixed subcommands (`branch`, `tag`, `stash`, `worktree`, `submodule`) are reads or writes depending on their flags, which a subcommand-only regex cannot express; `shlex` with `punctuation_chars=True` splits on shell operators so `ls && git add .` is caught, and keeps a quoted string as one token so `echo "git commit"` stays prose
2026-12-08 · P0-7 · the git allowlist is default-deny, and value-taking flags are accepted in `--flag=value` form only · `--contains HEAD` reads as a positional and is refused; refusing a read costs a round trip, allowing a write costs the rulebook
2026-12-08 · P0-7 · unparsable commands fail **closed** (exit 2 with the exception named) · a hook that allows what it could not understand is a hook that can be fed something it does not understand
2026-12-08 · P0-7 · `block_protected_paths.sh` anchors a relative path to `./` instead of duplicating each pattern · `*/secrets/*` needs a leading component; the alternative doubles the deny list, and the next protected prefix gets added to one half and forgotten in the other — which is exactly how `P-06` happened
2026-12-08 · P0-7 · `settings.json` allow entries for read-only git are 7 **exact** strings, not globs · `Bash(git branch *)` would also allow `git branch -D main`; anything outside the seven falls through to a prompt and the hook still has the final say
2026-12-08 · P0-7 · `tag` and `stash` are deliberately absent from `permissions.deny` · a deny pattern is subcommand-wide and is evaluated *before* the PreToolUse hook, so keeping them would re-break `git tag -l` no matter what the hook decides; they are carried by the hook, the only layer that sees the arguments
2026-12-08 · P0-7 · the new deny entries keep the file's existing `Bash(git <sub> *)` shape · bare `git gc` is then unmatched by the permission layer, exactly as bare `git add` already was; the hook blocks the bare forms, so this preserves the list's one convention instead of inventing a second one for half the entries
2026-12-08 · P0-7 · `tests/test_hooks.py` drives each real script as a subprocess with real hook JSON and `CLAUDE_PROJECT_DIR` pointed at `tmp_path` · the script's contract *is* "JSON on stdin, exit code out", so nothing in-process can stand in for it, and the logging hooks never append to the repo's own audit logs during a test run
2026-12-08 · P0-7 · cross-layer tests assert `settings.json` and the hook agree in both directions · every deny pattern must also be hook-blocked and every allowed read-only form must also be hook-allowed, so the divergence that made the first fix invisible cannot recur silently

2026-12-08 · P0-8 · the `slow` marker is applied by `tests/design/conftest.py`, not written on each test · a new module in that package cannot land in `make check`'s fast path by forgetting a decorator; the hook filters by path because a non-root `pytest_collection_modifyitems` is still handed the whole session's item list (measured: without the filter all 567 tests are marked and the default run deselects every one, pytest exits 5)
2026-12-08 · P0-8 · correctness counts asserted exactly, speed asserted as an order of magnitude or as a ratio · the seeds are fixed so every count is reproducible, but the ADRs quote timings from one machine and a CI runner is not that machine; ADR-002's decision rests on index-vs-scan, so the ratio (>100x) is asserted instead of the µs figure
2026-12-08 · P0-8 · ADR-006's three measured inputs are module constants plus a test that re-measures them · `sim/` passed the fan-out from test 2 to test 6 through a `fanout.npy` file on disk, which could silently go stale; the join is now an assertion (`test_adr006_measured_inputs_still_match_tests_1_to_3`) and nothing in `tests/design/` touches the filesystem
2026-12-08 · P0-8 · ADR-005 is a real simulation against a fake GitHub and key store, not the hand-counted arithmetic `sim/sim5_idempotency.py` used · the old script asserted its own bookkeeping; the port makes the three strategies produce the counts, and the crash fault now fires in both windows (before create, after create) so the reconciler is load-bearing — proven by mutation: deleting it loses 2,440 PRs
2026-12-08 · P0-8 · `sim/` keeps seven shims that forward to the tests instead of being deleted · `CLAUDE.md:35`, `docs/DECISIONS.md:3`, `docs/PRD.md:227`, `docs/KICKOFF_PROMPT.md:7`, `specs/01:80`, `specs/03:44`, `specs/06:48` and roadmap P1-11 all name a `sim/` path; shims keep those true with one implementation, and deleting files needs a permission ask plus frozen-doc edits
2026-12-08 · P0-8 · `sim/` stays out of the ruff/mypy excludes even though P0-1's comment promised P0-8 would bring it in · what is left there are loose scripts whose `from _shim import main` resolves through the script's own directory, which is not an import path mypy or ruff can see; the ported logic in `tests/design/` is inside the bar instead, and the comment was corrected rather than left lying
2026-12-08 · P0-8 · `jsonschema` imported with a narrowed `# type: ignore[import-untyped]` and `bool(...)` at the call site · jsonschema 4.26 ships no `py.typed`, and a `types-jsonschema` stub package would be a second dependency for one call
2026-12-09 · P0-GATE · every HTTP probe in the gate run uses `python3 -c "… urllib.request …"` rather than `curl` · all nine services and the six infra endpoints are on localhost, and urlopen keeps the commands plainly outside RULEBOOK §3b's "anything that calls the internet"; no behavioural difference, and the status plus body are easier to print together
2026-12-09 · P0-GATE · teardown is `docker compose down`, not `down -v` · the seven named volumes hold the Postgres init state (pgvector, the `mlflow`/`langfuse` databases) and the `events.raw` topic the gate log cites as evidence; deleting data is a §3b ask, and a cold-boot variant can be asked for on its own
2026-12-09 · P0-GATE · compose's health column is treated as evidence only for containers that declare a `healthcheck:` · `grafana`, `mlflow` and `prometheus` declare none, so their blank column means "no opinion", not "unhealthy"; they are verified over HTTP instead, and a wait loop keyed on `Health == healthy` can never terminate on them
2026-12-09 · P1-1 · Postgres DSN comes from `SUDARSHAN_POSTGRES_DSN`, default `postgresql://sudarshan:sudarshan@localhost:5432/sudarshan` · no spec names a DSN variable (specs name app-level config only, spec 01 §Config); this follows the `SUDARSHAN_BROKERS` precedent P0-4 set for the same kind of infrastructure setting, and the default matches `docker-compose.yml`'s own defaults so a laptop needs no env at all — approved by Rudra 2026-12-09
2026-12-09 · P1-1 · object storage reads `SUDARSHAN_S3_ENDPOINT` (default `http://localhost:9000`), `SUDARSHAN_S3_BUCKET` (default `sudarshan`), `SUDARSHAN_S3_REGION` (default `us-east-1`), `SUDARSHAN_S3_ACCESS_KEY` and `SUDARSHAN_S3_SECRET_KEY` · same reasoning as the DSN; the two **credentials deliberately have no default** — compose can carry a laptop default because it is one deployment, but a library shipping one would send it to whatever real endpoint is configured the day someone forgets the variable, so `s3_client()` raises naming both vars instead — approved by Rudra 2026-12-09
2026-12-09 · P1-1 · `Cursor` is an opaque per-source JSON object (`dict[str, Any]` → the `jsonb` column as-is), not a typed timestamp · the three v1 sources disagree about what "since" means: OSV pages a modified-since timestamp, GHSA a REST `Link` cursor, CISA KEV a `catalogVersion`; one shape would force two of the three to lie, and a runner-side guess ("newest published_at") is silently wrong — a too-new cursor skips reports permanently. This is also why PROP-005 was needed
2026-12-09 · P1-1 · `content_hash` is sha256 over the `RawReport`'s canonical JSON **excluding** `report_id`, `fetched_at` and `raw_uri` · the spec names the column but not what it hashes; those three fields differ on every fetch of an unchanged advisory (fresh UUID, wall clock, and a uri that embeds the date), so hashing any of them makes every re-fetch look new and defeats SM-4 entirely. Hashing the *report* rather than the upstream bytes also means a reformatted response is correctly the same advisory, while a changed fixed-version is correctly not — proven by mutation
2026-12-09 · P1-1 · backoff is full jitter, `uniform(0, min(60s, 1s * 2**(attempt-1)))`, with `retry_after` as a floor rather than a competitor · the spec says only "exponential backoff with jitter"; full jitter because every collector polls on one schedule from one process, so the convoy is the thing worth breaking up, and a jittered delay shorter than a source's own `Retry-After` would just earn another 429
2026-12-09 · P1-1 · a *per-item* malformed payload goes through `DeadLetterSink.dead_letter()`, while a whole unparseable response raises `MalformedPayload` · spec 01 §Edge cases says the collector **continues** after a dead letter, and a generator that raises is finished — so continuation can only live on the collector side. The raised form holds the cursor (a source-level problem), the per-item form advances it (one bad advisory must not wedge ingest)
2026-12-09 · P1-1 · dead-lettered payloads are stored under the spec's own `raw/{source}/{yyyy}/{mm}/{dd}/{source_id}.json` layout, not a second `deadletter/` prefix · §Topics requires a `payload_uri` but defines no layout for it, and a payload that failed to parse is still the source's raw payload; reusing the one defined layout invents no new path
2026-12-09 · P1-1 · `subject_key` handles all five `Subject` kinds with `assert_never`, using `reg:{jurisdiction}:{instrument}` and `sanctions:{list_name}` · §Topics gives `ecosystem:package` "(or `domain:x`, `vendor:x`, `reg:x`)", an illustrative list; regulations need the instrument because one jurisdiction has many, and leaving a union member unhandled would be a silent hole rather than a smaller feature. A test fails if `Subject` gains a member
2026-12-09 · P1-1 · the runner marks `raw_seen` **after** `producer.flush()`, not as each report is published, with an in-batch set catching duplicates inside one fetch · marking before the flush lets a crash record a report as seen that was never published, and that loss is unrecoverable — the replay drops it as a duplicate. Publishing twice is recoverable (SM-5 dedups); losing one silently is not
2026-12-09 · P1-1 · the numbered DDL lives inside the package at `sudarshan_common/sql/`, not under `deploy/` · service images are built with `uv sync --no-editable` and receive only `/app/.venv` (P0-6), so a migration under `deploy/` would not exist in the container that had to apply it; verified by inspecting the built wheel, and kept true by a test
2026-12-09 · P1-1 · `schema_version(filename PK, checksum, applied_at)` is the one table here no spec declares · it is machinery for applying the tables the specs do declare, added on Rudra's instruction so a later `ALTER TABLE` can ship as a new numbered file; `CREATE TABLE IF NOT EXISTS` alone cannot change an existing table, and editing an applied file is a silent no-op on every database that already ran it — hence the checksum being a hard error
2026-12-09 · P1-1 · `make check`'s pytest `addopts` now deselects `integration` as well as `slow` · the gate stays offline and side-effect free for the same reason it stays fast; P0-8's guard that pinned the exact `-m` string was relaxed to assert `not slow` is *present*, so another offline-only marker needs no test rewrite while dropping `not slow` still fails
2026-12-09 · P1-1 · `scripts/log_tool_use.sh` masks `NAME=value` and `--name value` in the command journal when the name mentions KEY/SECRET/TOKEN/PASSWORD/PASSWD/CREDENTIAL · RULEBOOK §3c says never print a secret, and P1-1 proved the journal is how it happens anyway: the hook wrote an inline credential verbatim into the committed `logs/commands.jsonl`. Over-masking is deliberate (`--key config.json` loses a filename, which costs the audit trail almost nothing) and masking runs before the 2000-char truncation. Short flags (`-p foo`) are deliberately untouched — `-p` is a port as often as a password — and a bare secret *argument* cannot be masked at all without knowing the value, so the committed journals are also scanned at `make check` time — instructed by Rudra 2026-12-09
2026-12-09 · P1-1 · `main`'s history is left as it is, although the same dev credential is in `920d084` (merged via PR #5); only the branch tip is amended · the value is the compose laptop default already published in plain text in `docker-compose.yml:97,131,248` since P0-2, so there is nothing to rotate, and rewriting a merged protected branch to scrub a value the same tree publishes anyway is cost without benefit — Rudra's call, 2026-12-09. A real credential would invert this: rotate first, rewrite second
2026-12-09 · P1-1 · credential-*shaped* literals are avoided in source and tests (env-var names assembled from a prefix, the laptop DSN built from parts, test values from `fake_secret(label)`) rather than silenced with `gitleaks:allow` · Gitleaks' `generic-api-key` flagged a constant whose *value* was the **name** of an env var (23 characters, entropy 3.59) — a false positive on a variable *name*, with no credential in it at all — and an allow comment would both hide future real findings in that file and tell the next reader a hardcoded credential is acceptable there; scanners match shape, not truth, so the cheapest durable answer is to not write the shape — Rudra's instruction, 2026-12-09

## P1-2 (2026-12-09) — OSV collector, SM-1 / SM-13
- `SUDARSHAN_OSV_ECOSYSTEMS` picks which dumps to read, defaulting to all six modelled
  ecosystems · because §Config does not name it and each ecosystem is a separate
  multi-megabyte download; an unknown name is refused rather than skipped, since OSV
  spells it `PyPI` and a typo'd name 404s on every poll, which reads as "no news".
- An OSV ecosystem outside `PackageSubject.ecosystem`'s frozen six is skipped and counted,
  not dead-lettered · because a `crates.io` advisory is not a malformed payload, and
  thousands of them per run would bury the real malformed ones.
- Only `ECOSYSTEM` and `SEMVER` ranges become `VersionRange`s · because a `GIT` range's
  events are commit hashes, and the Filters order `VersionRange` strings with `packaging`
  / `semver`; a hash there would hand that comparison something it cannot order.
- `aliases` = the record's own id, then its `aliases`, de-duplicated in order · because
  ADR-001's union-find joins on alias ids and the id is the one alias every record has.
- A CVSS v3 vector beats a `database_specific.severity` label when both are present ·
  because the rating scale is defined on the score; the fixture advisory is labelled
  `MODERATE` by its source and scores 7.4 (High) on its own vector.
- v2 and v4 vectors give no score at all · because they use a different metric set and a
  lookup table respectively, and a number from the wrong equation is worse than none.
- `report_id` is a `uuid5` over `(source, source_id, ecosystem, name)` · nothing depends
  on it (SM-4's hash excludes it), but a backfill that produces identical reports on every
  pass is much easier to reason about than one producing fresh uuid4s.
- Every `HttpZipSource` failure is `SourceUnavailable`, including a 404 · because that is
  the exception `IngestRunner` refuses to advance the cursor on, and a wrong ecosystem
  name must not be read as "that ecosystem had no advisories today".
- A `Retry-After` given as an HTTP date is ignored rather than converted · `None` means
  "use the exponential backoff", which is safe; a number guessed out of a date is not.
- The registry lives in `registry.py`, not `collectors/__init__.py` · keeps the import
  graph a tree, since `collectors.osv` imports `ingest` and `ingest` imports
  `collectors.base`.
- `backfill` reuses the normal ingest path rather than getting its own · because if replay
  went down a different route than production, §Test plan's "replay of one saved real day"
  would prove nothing about production.

## P1-3 (2026-12-14) — GHSA collector, SM-1 (PROP-007)
- The persisted cursor is a per-type `updated_at` watermark (`sort=updated&direction=asc`,
  inclusive `updated=>=<ts>`), not the `Link`-header page cursor spec 01 originally named
  · GitHub's own docs document `before`/`after` only as values taken from a `Link` header,
  never as something safe to replay in a later, separate poll, and `GET /advisories`
  defaults to newest-first, so a stored `rel="next"` cursor would walk backwards on every
  poll. PROP-007, approved 2026-12-14.
- Each `type` fetched (`reviewed`, `malware`) gets its own watermark key · `type` is
  single-valued (checked against the docs), so a poll makes two passes; mixing them into
  one watermark would let whichever type GitHub updates less often hold the other back.
  GHSA's own malware advisories are fetched rather than skipped in favour of OSV's
  `MAL-` ids, because SM-6's "two mirrors count once" is a trust-scoring rule for dedup
  (P1-5), not a license to stop fetching a real source.
- `vulnerable_version_range`'s free text is never parsed; only `first_patched_version` (a
  discrete, documented field) becomes `VersionRange.fixed` · GitHub's docs state no
  comparator grammar for the range string, and a wrong guess at it is worse than an
  acknowledged gap — mirrors `osv.py`'s GIT-range omission.
- `HttpAdvisoriesSource` only ever raises `SourceUnavailable`; JSON parsing (and
  `MalformedPayload`) live in `GhsaCollector._pages` · same split as `sources.py`/`osv.py`,
  so the dead letter's `source_id` can be the `type` being fetched, which only the
  collector knows.
- The registry gained `SINCE_CURSORS` (one seed-cursor builder per source) and `cli.py`
  was changed to use it instead of importing `osv.CURSOR_KEY` directly · the previous code
  would have seeded `backfill --source ghsa --since …` with OSV's `modified_since` key,
  which `GhsaCollector` never reads, silently making the rewind a no-op. Found and fixed
  before `ghsa` was registered, not after.
- `CollectorBuilder`'s shared Protocol dropped `source` (kept on each concrete builder
  with its own precise type) and gained `token` · `ZipSource` and `AdvisoriesSource` are
  unrelated types and no generic caller (only each collector's own tests) constructs a
  `source`, while `cli.py` calls whichever builder `--source` names without knowing which
  one that is, so `token` (like the existing `ecosystems`) has to be in the shared shape
  even though only one collector reads it.


## P1-5 (2026-12-14) — dedup worker
- Alias dedup nodes are namespaced `{subject key}#{alias}` · because P1-2 emits one `RawReport` per affected package, so one CVE across two packages would otherwise union into one cluster and a `CanonicalEvent` has exactly one `subject` — one package would silently vanish.
- `event_id = uuid5(EVENT_NAMESPACE, root)`, not `uuid4()` · because the worker publishes before it stores (ingest.py's ordering rule), and a random id would turn a crash in between into a second event for the same cluster instead of an idempotent replay.
- Trust is read from the collectors' `base_trust`, not a `sources` table · because SM-6 names a `sources` table that spec 01 §Tables and ARCHITECTURE §Core data model never define; an unrated source gets 0.2 (`EVENT_MODEL`'s "single unknown blog/social post"), never a default 0.9.
- "Independent sources" = distinct `source` names in v1 · because `EVENT_MODEL`'s trust table lists OSV and GHSA as two separate 0.9 sources and v1 has no actual mirror pair to group.
- `canonical_event.introduced`/`.fixed` mirror a single range only, NULL when there are several · because a flat pair cannot hold a set and storing only the first would make the column lie to P1-10; `subject jsonb` is authoritative.
- The §8a reconcile is driven from `canonical_event`, not `kev_entry` · because Rudra's constraint is that P1-4's `KevStore` is unchanged, and its `upsert`/`get` Protocol cannot answer "which CVEs were added since T".
- `dedup_fingerprint.root` is resolved through the union-find on read rather than rewritten on merge · because a merge cannot cheaply find every fingerprint row pointing at the losing root.
- A cluster merge keeps the **oldest** event's id (`first_seen_at`, then `event_id`) and retires the rest · because downstream work is keyed on `event_id` (ADR-005 hashes it into the delivery key), so the survivor must be the event those parts already know about; "whichever root union-by-rank picked" is not a fact about the world.
- `merged_roots` = "a root that pre-existed this report and is no longer its own parent", not "the root each `link` retired" · because the latter reports brand-new nodes as merged clusters and, after a *refused* union, reports the surviving rival as merged — which would have the worker delete the live event the conflict guard exists to keep separate.
- `PostgresCanonicalEventStore.save` deletes any row holding the same `id` under another `root` before upserting · because `id` is the primary key and `root` only UNIQUE, so a survivor moving root collides on the PK where `ON CONFLICT (root)` cannot see it.
- GS-1's flag ids are the six kinds spec 06 names, one rule each (`imperative_instruction`, `role_tag`, `ignore_previous`, `tool_call_json`, `hidden_unicode`, `base64_blob`) · because P1-5's `test_sm9_injection_flagged_text_does_not_change_the_lane` already assumed `imperative_instruction`, and one vocabulary now is one vocabulary for GS-10's `gate_decision.owasp` and P4-4's `sudarshan_shield_flags_total{kind}` later; every rule carries `owasp="LLM01"` from the start.
- The SM-9 hook runs in `ingest.run_once` **after** the SM-4 duplicate check, not before · because `content_hash` covers `injection_flags` (it is not in `VOLATILE_FIELDS`), so flagging first would make the duplicate digest a function of the shipped rule set and one new rule would make every unchanged advisory in `raw_seen` look like new content. Accepted consequence: stored reports are not retroactively re-flagged when rules change — that is a backfill, not an ingest concern.
- The hook sits at the ingest chokepoint rather than in each collector · because every collector already passes through `run_once`, and it preserves the P1-2/P1-3 guarantee that a collector hands the summary over untouched (`test_osv_collector.py`, `test_ghsa_collector.py` assert `injection_flags == []`).
- `hidden_unicode` tests Unicode general category `Cf` rather than a hand-written character list · because the character database already enumerates the format characters (verified: U+200B–U+200D, U+2060, U+00AD, U+FEFF, U+202A–U+202E all `Cf`), so a future zero-width or bidi control needs no code change.
- A base64 blob is a run of ≥ 40 base64 characters with Shannon entropy ≥ 4.5 bits/char, **or** ≥ 16 characters followed by `=` padding · because length alone cannot work (a sha256 digest is 64 characters of the base64 alphabet) and the measured separation is narrow but real — attack payload 4.86, camel-case identifier 4.13, sha256 3.67, sha1 3.83. Padding gets the cheaper second branch because `=` never appears inside an identifier, version or hash, so a short real blob (`aHR0cHM6Ly9ldmlsLmNvbQ==`, 24 chars) is caught without lowering the floor for everything.
- The keyword rules match an NFKC-folded copy with format characters removed, and NFKC is **not** treated as a homoglyph map · because fullwidth `Ｉgnore ｐrevious` folds to ASCII while Cyrillic `І` (U+0406) is its own letter and survives folding; confusable-script detection is its own rule and belongs with GS-11 in P2-10, so the test states the gap rather than implying coverage.
- GS-1 rules are narrowed against real advisory prose, each exclusion with a test · because a detector that fires on "users must upgrade", on `{"name": ...}` from a quoted `package.json`, on "allows a user to act as an administrator" or on "Affected system: Linux" would flag nearly the whole corpus and make the flag worthless to the reviewer who reads it.
2026-12-15 · P1-7 · Syft is run **twice** per snapshot (default, then with `javascript.include-dev-dependencies`) · DT-3 wants dev-vs-runtime scope, but Syft consumes the lockfile's `dev` flag as a filter and emits it nowhere — no `dev` field on `NpmPackageLockEntry`, and it never sets CycloneDX's `scope`. The set difference between the two scans is the only way to recover the fact from documented behaviour; reading `package-lock.json` ourselves would duplicate a cataloger Syft already ships
2026-12-15 · P1-7 · `direct` is derived as "appears in no other component's `dependsOn`" rather than "the root component depends on it" · Syft emits only package-to-package edges ("we only capture package-to-package relationships for now"), so there is no root edge to read. Limitation: where Syft emits no relationships at all (PyPI `requirements.txt`), every package reads as direct
2026-12-15 · P1-7 · `pinned` is decided by the **file name** the component was found in (a lockfile ⇒ pinned) rather than by inspecting version syntax · the lockfile is the thing that makes a version resolved, and a `==` in `requirements.txt` is still a constraint a resolver chose, not a lock
2026-12-15 · P1-7 · `vendored` matches **path segments**, not substrings · `vendored_helpers/` and `my_vendor/` are not vendor directories, and a false positive there drops a real dependency out of every future match
2026-12-15 · P1-7 · the clone token travels through a `GIT_ASKPASS` helper reading the environment, never argv and never the URL · argv is world-readable via `ps`, and `repo.url` is echoed into API responses and error messages (Rudra's condition §9a.1)
2026-12-15 · P1-7 · a failed snapshot is left in state `running` and recovered by `requeue_stale()` at the *start* of the next pass, rather than being requeued in the failure handler · found by test: requeuing inside the pass let the same pass re-claim the row and spend all of its `attempts` in one burst, leaving no gap for a transient upstream failure to clear. The same step also recovers rows stranded by a crashed worker
2026-12-15 · P1-7 · `/readyz` probes Postgres only when `SUDARSHAN_POSTGRES_DSN` is set · without it there is nothing but a laptop default to connect to, and a unit-test process answering 503 would claim "not ready" about a service with no database to be ready for. `create_app` gained an optional `readiness` callable so the other eight services keep the Phase 0 answer unchanged
2026-12-15 · P1-7 · webhook secret env var `SUDARSHAN_GITHUB_WEBHOOK_SECRET`; the clone token reuses the Sensor Mesh's `SUDARSHAN_GITHUB_TOKEN` · no spec names either; one GitHub credential for the product is easier to rotate than two names for one token

## 2026-12-15 · P1-10 (Filters)
- Rank reads the raw `epss` probability, not a percentile · `CanonicalEvent` has no
  `epss_percentile` field and SM-7/ADR-004/EVENT_MODEL §Lanes already route on the raw
  value (PROP-010 approved).
- `match` gains `item jsonb` · FI-8 makes the row the answer to a replay, and DT-2
  rewrites the twin on every push, so re-deriving the payload could publish a different
  item for the same key (PROP-013; PROP-009 amendment-1 precedent).
- "Possibly affected" = `pinned=false` on the item + forced route `judge` · neither
  FI-4's reachability enum nor FI-6's route enum has a member for it and both are frozen.
- Rank = Σ(wᵢ·sᵢ)/Σwᵢ over six 0..1 signals, weights `SUDARSHAN_FILTER_WEIGHT_*`,
  defaults kev 3.0 / epss 2.0 / severity 2.0 / reachability 1.5 / scope 1.0 / trust 0.5 ·
  normalising keeps `rank real` comparable across events; a KEV short-circuit to 1.0
  would tie every exploited item and destroy ordering where it matters most.
- Reachability weights: proven 1.0, unknown 0.5, not_reachable 0.1 · the gap at `unknown`
  is what stops an unanalysable repo being ranked as though it had been checked.
- FI-3 is a safe over-approximation, not a range intersection · `semver` 3.2.0 has no
  range satisfaction (checked), so an npm manifest range cannot be intersected without a
  new dependency; applied to `pypi` too, uniformly, even though `SpecifierSet` could be
  precise there, because splitting the ecosystems' semantics is how they drift apart.
  Costs some precision against PRD §6's ≥ 80% target; revisit in P1-11.
- `not_reachable` requires call-site evidence for the package; zero call sites is
  `unknown` · an unsupported language and a P1-9c name mismatch are indistinguishable
  from genuine non-use, and only one of the three is actually "not reachable".
- v1 refuses a non-package `Subject` to `review.queue` rather than routing it to
  `work.notice` · no v1 consumer reads a notice, and a silently-unread topic is worse
  than a loud refusal.
- Dependency pins `packaging==26.4`, `semver==3.2.0`, `hypothesis==6.170.0` · chosen to
  clear a two-week freshness window after checking PyPI release dates (Rudra's condition).
- Filters defines its own `Dependency` row and `TwinLookup`/`DependencyLookup` Protocols
  rather than importing `sudarshan_twin` · ARCHITECTURE §Services says the parts talk
  through the database and event log, never by direct call.

## P1-9d (2026-12-16)
- Idle poll interval 5 s, no second backoff layer · `run_once` already defers a failed
  row to the next pass's `requeue_stale` and abandons it past `max_attempts`; the loop's
  only addition is a wait, plus the same wait on a *store* failure, which is the one
  error `run_once` does not catch (confirmed by Rudra).
- Liveness budget = clone timeout + call-site timeout + 60 s, not "a few poll intervals"
  · one legitimate snapshot can take the whole 600 s clone timeout (spec 02 §Edge cases),
  and reporting a working twin as stalled is worse than noticing a wedged loop late. The
  per-claimed-row `on_progress` beat is what keeps a *backlog* of slow repos green.
- The heartbeat beats only after a pass that did not raise · so an unreachable Postgres
  shows up as a stale heartbeat, instead of `/healthz` needing a database probe of its
  own (Rudra's condition covered by one mechanism, not two).
- `run_loop` formats the traceback itself and scrubs it, rather than `logger.exception`
  · `exception()` renders inside the logging machinery, after the last point at which
  the DSN password could be redacted (DT-11).
- `redact` is a required argument with no default · a default of "do not redact" is the
  silent fallback the rulebook forbids, and it would hold until the first incident.
- `SUDARSHAN_POSTGRES_HOST` instead of putting `SUDARSHAN_POSTGRES_DSN` in compose · a
  literal `postgresql://user:***@host/db` is the shape secret scanners match on
  sight; `db.py` already assembles the DSN from parts for that exact reason.
- The worker publishes no host port · its HTTP server exists for the in-container
  healthcheck, and spec 00's map allots 8001–8009 to the nine parts, not a tenth.
- P1-7b accepts **both** `syft:location:0:path` and `:realPath`, `:path` first · the digest is pinned so the version cannot drift silently, and the fallback costs one tuple entry; the loop is per-suffix-then-per-property so a document carrying both resolves to the name Syft is known to emit, whichever it prints first.
- A `manifest_path` that is empty or carries a `..` segment becomes `<unknown>` and is logged, not raised · refusing would abandon a whole snapshot over one component's location, while the dependency itself is still good evidence; it is logged because `<unknown>` is indistinguishable from a renamed property, and that silence is what hid P1-9d's defect 2 for a task.
- `npm-locked`'s hand-written lockfile carries `version` and `dev` only, no `resolved`/`integrity` · those are facts about published tarballs an offline session cannot obtain, and inventing them would repeat P1-7's mistake in a new place; Syft parses the file regardless, which the recording proves.
- No synthetic `*.cdx.json` fixture survives P1-7b · cases a recording cannot express live as literal dicts inside the test, where no filename can imply they are tool output.

## P1-9c (2026-12-16)
- `IMPORT_ROOT_TO_DISTRIBUTIONS` is `dict[str, frozenset[str]]`, not `dict[str, str]` · an import root can legitimately be shipped by more than one distribution (not exercised by today's two entries, but the shape must not force a future entry to guess between candidates).
- Shipped only the two mismatches ROADMAP P1-9c names (`yaml`/`pyyaml`, `bs4`/`beautifulsoup4`) rather than a larger hand-picked set · each entry needs real evidence from the package's own wheel, and a bigger list now would be guessing ahead of what P1-11's real-repo measurement will actually show is needed.
- Verified each entry by downloading the distribution's current wheel from pypi.org/files.pythonhosted.org into a temp dir and reading `top_level.txt` (or, when a wheel ships none, the wheel's own file listing) rather than trusting memory or a live call per event · no installed-package metadata exists for a repo Sudarshan only scans, so this was the only evidence-based source available without adding a runtime network dependency; temp dir deleted after inspection, nothing executed from either archive.
- The table lookup in `matching.py` is guarded to `subject.ecosystem == "pypi"` · DT-4 keeps npm names as published, so there is no equivalent gap to close there, and consulting a PyPI-only table for other ecosystems could only ever produce an accidental false match.

## P1-9b (2026-12-17, PROP-011 with Rudra's 4 amendments)
- `withdrawn` lives on `SourceRef`, not only on `RawReport`/`CanonicalEvent` · amendment 1 needs "every source report in the cluster", and `sources: list[SourceRef]` is already the one place per-source state about a cluster is kept (trust, url) — a second, separate structure would duplicate that bookkeeping and could drift from it.
- An existing `SourceRef` row is *replaced* on a repeat report from the same `(source, source_id)` (`_with_source`) rather than left as the first-seen row (its prior behaviour) · a later report's `withdrawn` has to be able to overwrite an earlier one in both directions, including back to `None` (amendment 2's un-withdraw) — leaving the row alone would make un-withdraw silently impossible.
- `_cluster_withdrawn` is a plain `all(...)` / `max(...)` over `sources`, not stored as its own flag anywhere · it is pure of the current `sources` list, so computing it fresh on every merge/report can never drift from what `sources` actually says, which a cached copy could.
- A cluster merge's retired event is **republished** (`worker.py::_supersede`), not only flagged · PROP-009 amendment 2's whole complaint was "nothing on the lane topics can tell Delivery"; setting `superseded_by` on a model that is immediately deleted from the store without ever reaching a topic would not have fixed that. The `review.queue` announcement stays alongside it rather than being removed, because a merge is rarer and higher-consequence than an ordinary version bump and is where Rudra actually looks.
- The retired event's republish bumps its own `version` by one rather than copying the survivor's · the two events had independent version histories up to the merge, and the retired id's `version` only needs to keep moving forward for its own consumers (FI-8's idempotency key), not agree with the survivor's.
- The colon/spaced masking rule in `scripts/log_tool_use.sh` is a **second** regex (`SPACED_ASSIGNMENT`), not a widened separator on `ASSIGNMENT`, and its bare-value class stops at `@` and `/` · `ASSIGNMENT`'s `\S*` value is deliberately greedy, but with a colon separator that same greed turns `https://x-access-token:<tok>@github.com/o/r.git` into `https://x-access-token:***` and throws away the host and path the journal line exists to record (CHORE-log-masking, PROP-017).
- The hook's secret-name vocabulary is copied from Gitleaks' `generic-api-key` keyword list rather than chosen freely · the gate decides what counts as a leak, so any name the gate calls secret-ish and the masker does not is a leak waiting for the right punctuation; the alignment is a snapshot taken 2026-12-18, and PROP-017 records that our gate's version is unpinned.
- `test_the_repos_own_command_journal_carries_no_unmasked_secret` skips values matching `^[A-Z][A-Z0-9_]*$` · an all-caps identifier is a *name*, not a credential (the entropy-3.59 P1-1 hit was an env-var name, and three such lines are already committed); skipping the shape rather than the line numbers keeps the guard honest about new lines, at the stated cost that a credential spelled in upper snake case passes this test — the hook's name-based masking is the control that still stands there.
2026-12-24 · P2-6 · Gitleaks goes into the context and shield images when they first call it (P2-4, P2-9), not now · an unused binary only adds CVEs to triage
2026-12-24 · P2-6 · redaction replaces a multi-line secret with the same number of lines · GS-5 checks every cited `file:line`
2026-12-24 · P2-6 · every scan starts with a newline · Gitleaks skips input that begins with an archive or PDF signature and calls it clean
2026-12-24 · P2-6 · supersedes "every scan starts with a newline": a canary token at both ends of every scanned file must be reported, or the scan fails · one newline did not stop every kind of silent skip, and a canary catches kinds nobody listed
2026-12-24 · P2-6 · a snippet showing part of a private key, a Kubernetes Secret or an encoded secret is withheld whole · picking out the secret parts by hand opened a new gap with every fix
2026-12-24 · P2-2 · golden cases store links, line numbers and line hashes, no source code · this repo is public and one of the source repos states no licence
2026-12-24 · P2-2 · `relevant` in a golden case means exactly "an installed version is in range", checked by a comparison written apart from Filters · the set must be able to disagree with Filters
2026-12-24 · P2-2 · deliberate demo and test-fixture repos are not used as cases · they show what their author wanted to show, not what real code does
2026-12-24 · P2-2 · `exploited` in a golden case needs a recorded check against CISA's file at a fixed commit; "not checked" is written in `SOURCES.md` · the schema has only true and false, and an unchecked `false` was wrong for CVE-2023-4863
2026-12-24 · P2-2 · `relevant` with `unknown` is not allowed as an expected answer; from a system it counts as affected · an answer key holds only what can be proven
2026-12-24 · P2-2 · `call_sites` in a golden case holds the real calls, added by hand where the twin's parser misses them, and `SOURCES.md` says so · an answer key must not copy our own mistakes
2026-12-24 · P2-1 · the official MLflow `-full` image, not a Dockerfile of ours · it already ships both drivers, so there is no image to patch or scan (changes PROP-020's option 1, approved by Rudra)
2026-12-24 · P2-1 · a missing Langfuse address or key raises; an unreachable server does not · a missing address would send traces to Langfuse's cloud, and a watching tool must never stop the system
2026-12-24 · P2-1 · only an exception's type goes into a trace, never its message · the text can quote a secret or a repo's code (RULEBOOK §9)

2026-12-24 · SEC-clone-token · only github.com repos can be registered or cloned · the token is GitHub's and the webhook is GitHub's, so no other host can work today; another host needs its own credential first
2026-12-24 · SEC-clone-token · the check runs at registration and again before git · rows stored before this check existed are still in the table
2026-12-24 · SEC-clone-token · the askpass helper reads the server name from git's prompt · it is the only check that also holds after a redirect
2026-12-24 · SEC-clone-token · compose ports bind to 127.0.0.1, not a firewall rule · Docker's own rules let published ports past ufw
2026-12-24 · P2-2 · a call through a renamed import is left out of a golden case and named in `SOURCES.md` · the online test looks for the real name on the cited line, and loosening it would let wrong lines through
2026-12-25 · P2-4 · a long advisory is cut so that 2,000 tokens stay for code · 2,000 is the lower end of CR-2's evidence range; otherwise one long advisory pushes out every snippet
2026-12-25 · P2-4 · facts over the 6,000 token limit raise an error · CR-2 forbids both dropping a fact and going over the limit, so a person has to look
2026-12-25 · P2-4 · golden cases are split for tuning by a hash of the package name · two cases about one flaw share an advisory and must not sit on both sides
2026-12-26 · P2-4 · a file with a key or an encoded secret is left out of a stored copy whole · such secrets have no reliable edges (P2-6)
2026-12-26 · P2-4 · reading and deleting objects is a protocol of its own · callers that only write should not be handed a way to delete
