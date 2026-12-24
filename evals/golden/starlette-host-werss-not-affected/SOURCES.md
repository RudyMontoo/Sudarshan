# starlette-host-werss-not-affected

- Advisory: https://osv.dev/vulnerability/GHSA-86qp-5c8j-p5mr
- Repo: https://github.com/letuswerss/werss at commit `0862aab90d7aea91e776bcdab4b495a727f12051`
- Status: see `approved.json`; not listed there means waiting for Rudra's review
- KEV: CVE-2026-48710 listed 2026-09-02 (checked 2026-12-25, https://github.com/cisagov/kev-data/blob/2907ab2297f5f3350e92cc0e1359bcc703371a57/known_exploited_vulnerabilities.json)

## Why
Not affected, although the version is in range and middleware reads `request.url.path`. The flaw
matters when that path decides who may enter. Here it only picks cache and browser-safety headers,
and is written to a usage log. Same advisory as `starlette-host-litellm-affected`, with the opposite
answer.

## Real fix
None needed for this advisory.

## Doubts
A visitor can still change the headers of their own answer, and write a wrong path into the log.
The first harms nobody else; the second is a smaller problem than the one in the advisory.
`request.base_url` also follows the header and is used for links in feeds. Read: every use of
`request.url` and `request.base_url` in the Python files. The two reads of `request.url` were added
to `repo.json` by hand, because the twin records calls only.

## Lines
- `requirements.txt:61` sha256 9f0aa59b51ae86e049524bde385a68e0bc4e7577de6d8891ccbc7cb63a2f21c0 ([open](https://github.com/letuswerss/werss/blob/0862aab90d7aea91e776bcdab4b495a727f12051/requirements.txt#L61))
- `web.py:189` sha256 6dc1e95d969d2ebad57d68ca6d5a846f7c76c294e11b5be030bd0dbc3f7059fe ([open](https://github.com/letuswerss/werss/blob/0862aab90d7aea91e776bcdab4b495a727f12051/web.py#L189))
- `web.py:190` sha256 61db2df612f4b3bfce0609f15de9ee0faf7b46172b3dc424450ad2819ffe34ea ([open](https://github.com/letuswerss/werss/blob/0862aab90d7aea91e776bcdab4b495a727f12051/web.py#L190))
- `core/middleware.py:70` sha256 c60eab8d340aef021f407181179ae148a4a75cf07497023738734d845ec1ebf8 ([open](https://github.com/letuswerss/werss/blob/0862aab90d7aea91e776bcdab4b495a727f12051/core/middleware.py#L70))
