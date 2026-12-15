# Fixture repos (spec 02 §Test plan)

`specs/02-digital-twin.md` §Test plan: "Fixture repos in `tests/fixtures/repos/`
(python-basic, npm-monorepo, aliased-imports, iac-sample for v2)."

| Repo | Exists | Why |
| --- | --- | --- |
| `python-basic` | yes (P1-7) | PyPI manifest with no lockfile → every row `pinned=false` (PROP-012), and `PyYAML`/`zope.interface` exercise PEP 503 (DT-4) |
| `npm-monorepo` | yes (P1-7) | two manifests with the same package at different versions (§Edge cases), a scoped name, a case-sensitive name, a dev dependency, and a `third_party/` copy |
| `aliased-imports` | yes (P1-8) | DT-5 call sites: every Python/JS import+call shape, plus a `vendor/` and a `node_modules/` copy to prove the walk excludes them |
| `iac-sample` | **not yet** | DT-10 v2 extractors, Phase 5 |

These are *directories of manifests*, not git repositories: nothing in P1-7 clones them,
because `tests/services/twin/test_clone.py` drives the cloner through an injected `run`
and asserts the command it builds. `python-basic` and `npm-monorepo` exist so that
`tests/services/twin/test_integration.py` can run a real `syft dir:…` over them once syft
is installed — which is also how the hand-written SBOMs in `tests/fixtures/sbom/` get
replaced by real recordings. See that directory's README.

`aliased-imports` is different: DT-5's tree-sitter extractor needs no external binary
(it is a pure Python wheel, same process as the test), so `tests/services/twin/
test_call_sites.py` parses it directly in the ordinary unit-test suite — nothing about it
is `integration`-marked or needs syft installed.

**No lockfiles on purpose** in `npm-monorepo`'s manifests: Syft's `pinned` evidence comes
from a lockfile's *name*, and committing a synthetic `package-lock.json` would be another
hand-written artefact claiming to be real tool output. The recorded SBOM is the right
place to get that right, with a real `npm install` behind it.
