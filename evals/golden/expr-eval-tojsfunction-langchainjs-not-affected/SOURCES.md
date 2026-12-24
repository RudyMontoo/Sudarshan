# expr-eval-tojsfunction-langchainjs-not-affected

- Advisory: https://osv.dev/vulnerability/GHSA-q9v2-7m5w-4693
- Repo: https://github.com/langchain-ai/langchainjs at commit `e346ec85b011984f3e9b2c51e73c669a26377e6a`
- Status: see `approved.json`; not listed there means waiting for Rudra's review
- KEV: CVE-2026-12866 not listed (checked 2026-12-25, https://github.com/cisagov/kev-data/blob/2907ab2297f5f3350e92cc0e1359bcc703371a57/known_exploited_vulnerabilities.json)

## Why
Not affected by this flaw. It is in one function, `toJSFunction()`, which turns a formula into real
JavaScript. LangChain's calculator is the only place that uses expr-eval, and it calls `Parser.evaluate()`,
which works the formula out step by step and never goes through `toJSFunction()`.

No fixed version exists: every release up to the last one, 2.0.2, has the flaw.

## Real fix
Nothing to do for this flaw. No fixed version exists. The maintainers later replaced expr-eval with
another package, because of a different flaw, in [this change](https://github.com/langchain-ai/langchainjs/commit/ecc7a8a33f86292124a77a34028c0a39e326ac48).

## Doubts
The hardest case of the group. A language model writes the formula, so the text is not trusted, and
expr-eval has two more flaws, in `evaluate()` itself (CVE-2025-12735 and CVE-2025-13204). The first needs
crafted variables, and none are passed here. The second may well reach this repo. They are other
events; this answer covers `toJSFunction()` only, and leaving the package is still wise.

## Lines
- `yarn.lock:22078` sha256 0b3f51b926e6f27f54fe9b5daa4da3df8e4c2f24dfbc3f646cc24577bcb925f2 ([open](https://github.com/langchain-ai/langchainjs/blob/e346ec85b011984f3e9b2c51e73c669a26377e6a/yarn.lock#L22078))
- `libs/langchain-community/package.json:41` sha256 cb70146a51efa25655fa7a8d942b41739da39c6e2c5a9a67afbf0dc3db9eaab4 ([open](https://github.com/langchain-ai/langchainjs/blob/e346ec85b011984f3e9b2c51e73c669a26377e6a/libs/langchain-community/package.json#L41))
- `libs/langchain-community/src/tools/calculator.ts:1` sha256 8f8c5d2af814a42470da76998aad413b91f6c8e947b4ed8c693157ebee5b2403 ([open](https://github.com/langchain-ai/langchainjs/blob/e346ec85b011984f3e9b2c51e73c669a26377e6a/libs/langchain-community/src/tools/calculator.ts#L1))
- `libs/langchain-community/src/tools/calculator.ts:32` sha256 bbc6299ba423d6291b142623bafcf4b3d8897b5b87db09b0475159ce6da7ae48 ([open](https://github.com/langchain-ai/langchainjs/blob/e346ec85b011984f3e9b2c51e73c669a26377e6a/libs/langchain-community/src/tools/calculator.ts#L32))
