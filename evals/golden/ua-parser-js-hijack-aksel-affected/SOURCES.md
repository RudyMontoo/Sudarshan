# ua-parser-js-hijack-aksel-affected

- Advisory: https://osv.dev/vulnerability/GHSA-pjwm-rvh2-c87w
- Repo: https://github.com/navikt/aksel-website at commit `3354bfa68750a1bd75a2484acc80f386f6747e3a`
- Status: see `approved.json`; not listed there means waiting for Rudra's review
- KEV: CVE-2021-4229 not listed (checked 2026-12-24, https://github.com/cisagov/kev-data/blob/2907ab2297f5f3350e92cc0e1359bcc703371a57/known_exploited_vulnerabilities.json)

## Why
Affected. The lockfile holds 0.7.29, one of the three releases published with malicious code.
The repo never names the package itself; `fbjs` brings it in. No call is needed: the advisory
counts any computer where the package is installed as compromised.

## Real fix
The maintainers moved the lock to 0.7.30 in the next commit, `09036ceeae44`.

## Doubts
`reachable` is `proven` because installing is enough, not because a call was found.

## Lines
- `yarn.lock:12208` sha256 86ea329f474e2997f7e88ed380aed82d8d1635dab9f3b168906d5d64f283ecec ([open](https://github.com/navikt/aksel-website/blob/3354bfa68750a1bd75a2484acc80f386f6747e3a/yarn.lock#L12208))
- `yarn.lock:5671` sha256 0b4582971eaa29bf9b63246fb084891c85b308ad3853549dd8f98a0c9708b0e5 ([open](https://github.com/navikt/aksel-website/blob/3354bfa68750a1bd75a2484acc80f386f6747e3a/yarn.lock#L5671))
- `yarn.lock:12209` sha256 e51367ba53b8d9b5362e8023f13013213f16e664d9ad5ed43932194b2c5f7652 ([open](https://github.com/navikt/aksel-website/blob/3354bfa68750a1bd75a2484acc80f386f6747e3a/yarn.lock#L12209))
