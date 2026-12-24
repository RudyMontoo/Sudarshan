# multer-leak-librechat-patched-not-affected

- Advisory: https://osv.dev/vulnerability/GHSA-44fp-w29j-9vj5
- Repo: https://github.com/danny-avila/LibreChat at commit `9c70d1db969949a5f2f427f447899151e7055638`
- Status: see `approved.json`; not listed there means waiting for Rudra's review
- KEV: CVE-2025-47935 not listed (checked 2026-12-24, https://github.com/cisagov/kev-data/blob/2907ab2297f5f3350e92cc0e1359bcc703371a57/known_exploited_vulnerabilities.json)

## Why
Not affected. The flaw is fixed in 2.0.0 and the lock holds 2.0.1. The calls to multer are
the same as in `multer-leak-librechat-affected`, the release before, so only the version decides.

## Real fix
This is the fixed release. Nothing to do.

## Doubts
multer 2.0.1 has other flaws, published later. Two sound almost the same: GHSA-xf7r-hgr6-v32p and
GHSA-3p4h-7m6x-2hcm are also about uploads that are not cleaned up. They are other events with their
own fixed versions, so an answer that mixes them in is wrong for this one.

## Lines
- `package-lock.json:37510` sha256 3e9895c5e8f376249345636742b5fb97c2adb3b4e4e6b4e3a5c0f7ae774b45fd ([open](https://github.com/danny-avila/LibreChat/blob/9c70d1db969949a5f2f427f447899151e7055638/package-lock.json#L37510))
- `api/package.json:90` sha256 18f70e9118efb6411c4c3fe00ace7c3838a85bc5aab28dd335281222eb06b11c ([open](https://github.com/danny-avila/LibreChat/blob/9c70d1db969949a5f2f427f447899151e7055638/api/package.json#L90))
