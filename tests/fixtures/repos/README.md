# Fixture repos (spec 02 §Test plan)

`specs/02-digital-twin.md` §Test plan: "Fixture repos in `tests/fixtures/repos/`
(python-basic, npm-monorepo, aliased-imports, iac-sample for v2)."

| Repo | Exists | Why |
| --- | --- | --- |
| `python-basic` | yes (P1-7) | PyPI manifest with no lockfile → every row `pinned=false` (PROP-012), and `PyYAML`/`zope.interface` exercise PEP 503 (DT-4) |
| `npm-monorepo` | yes (P1-7) | three bare `package.json` manifests. **Records as an empty SBOM** — a Syft v1.57.2 directory scan has no `javascript-package-cataloger`, so a manifest with no lockfile yields nothing (P1-7b). Kept, with a test, so the finding cannot be forgotten |
| `npm-locked` | yes (P1-7b) | what `npm-monorepo` was *meant* to prove, from a real lockfile: `pinned=true`, a scoped name, `semver` at two versions in two manifests (§Edge cases), a `vendor/` copy, and a `dev: true` entry for DT-3's two-run diff |
| `aliased-imports` | yes (P1-8) | DT-5 call sites: every Python/JS import+call shape, plus a `vendor/` and a `node_modules/` copy to prove the walk excludes them |
| `iac-sample` | **not yet** | DT-10 v2 extractors, Phase 5 |

These are *directories of manifests*, not git repositories: nothing in P1-7 clones them,
because `tests/services/twin/test_clone.py` drives the cloner through an injected `run`
and asserts the command it builds. `python-basic`, `npm-monorepo` and `npm-locked` are
what a real `syft dir:…` is run over — **done in P1-7b**, with the digest-pinned image
rather than a host install, and the output is what `tests/fixtures/sbom/*.cdx.json` now
holds. See that directory's README for the exact command and version.

`aliased-imports` is different: DT-5's tree-sitter extractor needs no external binary
(it is a pure Python wheel, same process as the test), so `tests/services/twin/
test_call_sites.py` parses it directly in the ordinary unit-test suite — nothing about it
is `integration`-marked or needs syft installed.

**No lockfiles on purpose** in `npm-monorepo`'s manifests: Syft's `pinned` evidence comes
from a lockfile's *name*, and that stance still holds — P1-7b did not add one. What P1-7b
found is that the stance costs more than intended: with no lockfile, a Syft v1.57.2
directory scan catalogues **nothing at all** from those manifests, so `npm-monorepo`
cannot show `pinned=false` either, only "no components".

`npm-locked` is the answer, and the line it draws is worth being explicit about. Its
`package.json` and `package-lock.json` are hand-written, like every manifest in this
directory — a fixture repo is input, and input is allowed to be made up. Its **SBOM is
recorded**, because an SBOM is *tool output*, and a hand-written claim about what a tool
emits is what broke `pinned` for two tasks. The lockfile carries `version` and `dev` only:
no `resolved` URL and no `integrity` hash, because those are facts about real published
tarballs that an offline session cannot obtain, and inventing them would be the same
mistake in a new place.
