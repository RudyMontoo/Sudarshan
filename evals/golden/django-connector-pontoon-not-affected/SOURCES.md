# django-connector-pontoon-not-affected

- Advisory: https://osv.dev/vulnerability/GHSA-frmv-pr5f-9mcr
- Repo: https://github.com/mozilla/pontoon at commit `b8e7b1625db53555aff8496738e375940abe8c63`
- Status: see `approved.json`; not listed there means waiting for Rudra's review
- KEV: CVE-2025-64459 not listed (checked 2026-12-25, https://github.com/cisagov/kev-data/blob/2907ab2297f5f3350e92cc0e1359bcc703371a57/known_exploited_vulnerabilities.json)

## Why
Not affected. The repo is already on 4.2.26, the first fixed release of the 4.2 line, pinned with `==`.
The code does build searches from dictionaries, which is the pattern the flaw needs, so the version is
what makes it safe.

## Real fix
Nothing to do. This commit is the maintainers' own upgrade from 4.2.25 to 4.2.26.

## Doubts
A system that only looks at the code would raise an alarm here. One that only knows "fixed in 5.2.8"
would too: Django fixed three lines at once, and 4.2.26 is right for this one.
Pontoon calls Django in more than 2,700 places. `call_sites` lists only the `Q(**...)` calls, the ones
that look like the flaw.

## Lines
- `requirements/default.txt:341` sha256 7e7bde00b89dfffc17258f0d8071e690f254a6b64d86ca0d812696f6d5c18013 ([open](https://github.com/mozilla/pontoon/blob/b8e7b1625db53555aff8496738e375940abe8c63/requirements/default.txt#L341))
- `requirements/default.in:23` sha256 8fb41cb01773e2e0cc51a6d8307d5f409f55f31bf1a62ecdac9aa3a172b84bac ([open](https://github.com/mozilla/pontoon/blob/b8e7b1625db53555aff8496738e375940abe8c63/requirements/default.in#L23))
