# Fixture repos (spec 02 §Test plan)

`specs/02-digital-twin.md` §Test plan: "Fixture repos in `tests/fixtures/repos/`
(python-basic, npm-monorepo, aliased-imports, iac-sample for v2)."

| Repo | Exists | Why |
| --- | --- | --- |
| `python-basic` | yes (P1-7) | PyPI manifest with no lockfile → every row `pinned=false` (PROP-012), and `PyYAML`/`zope.interface` exercise PEP 503 (DT-4) |
| `npm-monorepo` | yes (P1-7) | two manifests with the same package at different versions (§Edge cases), a scoped name, a case-sensitive name, a dev dependency, and a `third_party/` copy |
| `aliased-imports` | **not yet** | DT-5 call sites, P1-8 |
| `iac-sample` | **not yet** | DT-10 v2 extractors, Phase 5 |

These are *directories of manifests*, not git repositories: nothing in P1-7 clones them,
because `tests/services/twin/test_clone.py` drives the cloner through an injected `run`
and asserts the command it builds. They exist so that
`tests/services/twin/test_integration.py` can run a real `syft dir:…` over them once syft
is installed — which is also how the hand-written SBOMs in `tests/fixtures/sbom/` get
replaced by real recordings. See that directory's README.

**No lockfiles on purpose** in `npm-monorepo`'s manifests: Syft's `pinned` evidence comes
from a lockfile's *name*, and committing a synthetic `package-lock.json` would be another
hand-written artefact claiming to be real tool output. The recorded SBOM is the right
place to get that right, with a real `npm install` behind it.
