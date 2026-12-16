# SBOM fixtures — RECORDED SYFT OUTPUT (P1-7b, 2026-12-16)

Every `*.cdx.json` here is the output of a real `syft` run over a fixture repo in
`tests/fixtures/repos/`, passed through `tests/_sbom_scrub.py` and nothing else.

**They used to be hand-written**, from the published CycloneDX format and Syft's source,
during P1-7 (2026-12-14) when syft was not installed and Context7 was unavailable. They
were faithful to the documentation and wrong about reality: the documents spelled the
location property `syft:location:0:realPath`, Syft v1.57.2 emits `syft:location:0:path`,
and `sbom.py` matched the documented name. So `tests/services/twin/test_sbom.py` stayed
green for two tasks while **every real snapshot wrote `manifest_path='<unknown>'` and
`pinned=false` for every dependency of every repo** — found by the first end-to-end
compose run (`logs/work/2026-12-16_P1-9d.md` §8b defect 2) and fixed in P1-7b.

That is why this directory holds recordings now, and why
`tests/services/twin/test_sbom_fixtures.py` checks the recordings themselves rather than
trusting them.

## Tool version

| | |
| --- | --- |
| syft | **v1.57.2** (`GitCommit 1a72047f`, `SchemaVersion 16.1.13`) |
| image | `ghcr.io/anchore/syft:v1.57.2@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a` |
| CycloneDX | `specVersion 1.7` |

The digest is the same one `services/twin/Dockerfile` copies the binary from, so the
fixtures and the service are recorded from the identical build.
`test_sbom_fixtures.py::test_p1_7b_every_recorded_fixture_names_the_syft_that_produced_it`
asserts the version out of each file's own `metadata.tools`.

## How each file was produced

```bash
IMG=ghcr.io/anchore/syft@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a
printf 'javascript:\n  include-dev-dependencies: true\n' > /tmp/syft.yaml

# <fixture> is the repo name; add `--config /syft.yaml` (mounted) for a `.dev.` recording.
docker run --rm --network none -v "$PWD/tests/fixtures/repos/<fixture>:/src:ro" "$IMG" \
  dir:/src -o cyclonedx-json \
  | uv run python tests/_sbom_scrub.py <fixture> \
  > tests/fixtures/sbom/<fixture>.cdx.json
```

| File | Repo | Extra flags | What it is for |
| --- | --- | --- | --- |
| `python-basic.cdx.json` | `python-basic` | — | pypi rows from `requirements.txt`: `pinned=false` (no lockfile), plus one `type:"file"` component with no purl |
| `npm-locked.cdx.json` | `npm-locked` | — | `pinned=true` from a real `package-lock.json`, a scoped `%40babel/core` purl, `semver` at two versions in two manifests, `vendored=true` under `vendor/`, and real `dependsOn` edges |
| `npm-locked.dev.cdx.json` | `npm-locked` | `--config` | the other half of DT-3's two-run diff: identical but for `eslint`, the lockfile's one `dev: true` entry |
| `npm-monorepo.cdx.json` | `npm-monorepo` | — | **zero components, on purpose** — see below |

`--network none` is deliberate: the scan needs no network, and the only thing it breaks is
Syft's own "is there a newer version" check, which writes to stderr and changes nothing in
the document.

### Why `npm-monorepo` records as an empty document

A Syft v1.57.2 **directory** scan has no `javascript-package-cataloger` — only
`javascript-lock-cataloger` (`syft … -vv` prints the full cataloger list). A bare
`package.json` therefore yields nothing, which is exactly what `npm-monorepo` holds, so
its recording has no `components` key at all. The hand-written file it replaced claimed
six npm packages at `services/{a,b}/package-lock.json` — paths that do not exist in that
fixture repo.

Rather than drop the npm coverage or commit a lockfile into `npm-monorepo` (whose README
keeps it lockfile-free on purpose), P1-7b added `tests/fixtures/repos/npm-locked`. The one
empty recording stays because it pins the finding:
`test_sbom.py::test_p1_7b_a_bare_package_json_records_no_components` is what stops someone
re-adding a hand-written npm SBOM on the assumption that manifests are enough. The
`--config` run over the same repo is just as empty and was deleted rather than committed —
one empty document makes the point, two are clutter.

## What the scrubber touches

`tests/_sbom_scrub.py` rewrites exactly three fields, to fixed constants, and nothing
else:

| Field | Becomes | Why |
| --- | --- | --- |
| `serialNumber` | `urn:uuid:0000…0000` | a fresh UUID per run; identifies nothing |
| `metadata.timestamp` | `1970-01-01T00:00:00Z` | wall clock; dates the file and makes every re-record a diff |
| `metadata.component.name` | the fixture repo's name | the path Syft was pointed at (`/src`) |

Everything else — every component, every `dependsOn` edge, every `syft:*` property, every
file hash — passes through byte for byte, which
`test_p1_7b_the_scrubber_changes_no_meaning` asserts rather than promises. The scrubber is
deterministic and idempotent, and refuses a document that is not shaped like a Syft
CycloneDX recording instead of passing it through.

No host path can reach a fixture in the first place, because the recording command always
mounts the repo at `/src`; the fixtures are scanned for home directories, usernames,
emails and credential shapes anyway
(`test_p1_7b_no_recorded_fixture_carries_machine_or_credential_text`).

## Re-recording

Run the command above and diff. A difference is a difference in what Syft says — either a
new version behaving differently (update the table above and `services/twin/Dockerfile`
together), or a changed fixture repo. If the diff touches `syft:location:*`, read
`sbom.py`'s `LOCATION_PATH_PROPERTY_SUFFIXES` before touching anything else.

`tests/services/twin/test_integration.py` runs the real binary from the **host** against
these same repos; it is `integration`-marked and skips when syft is not installed, which
is precisely why the recordings exist.
