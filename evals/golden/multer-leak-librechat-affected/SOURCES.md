# multer-leak-librechat-affected

- Advisory: https://osv.dev/vulnerability/GHSA-44fp-w29j-9vj5
- Repo: https://github.com/danny-avila/LibreChat at commit `f7777a2723e8e51f3ff464d4e672db46905964a5`
- Status: see `approved.json`; not listed there means waiting for Rudra's review
- KEV: CVE-2025-47935 not listed (checked 2026-12-24, https://github.com/cisagov/kev-data/blob/2907ab2297f5f3350e92cc0e1359bcc703371a57/known_exploited_vulnerabilities.json)

## Why
Affected. When an upload breaks off with an error, multer before 2.0.0 leaves its parser open, so
memory and open files pile up until the server stops. LibreChat locks 1.4.5-lts.1 and sends every
file upload through multer. The advisory names no safe way to use it: all uploads count.

## Real fix
The maintainers moved to multer 2.0.1 in v0.7.9-rc1 (see `multer-leak-librechat-patched-not-affected`).

## Doubts
The upload routes need a login, so the attacker is a user. Limits on the number of uploads run
before multer on most routes and slow the attack down; the route for speech has multer first.
The memory growth was not measured.

## Lines
- `package-lock.json:34160` sha256 29f6f44a50be24dd1e327f2516b88e10a9eeece226dcdd2d7b450cee240bc421 ([open](https://github.com/danny-avila/LibreChat/blob/f7777a2723e8e51f3ff464d4e672db46905964a5/package-lock.json#L34160))
- `api/server/routes/files/multer.js:74` sha256 a7d0b729d52cf76c388f51afb66a9207737d4f12910afe9e3a5ad71f1894c6db ([open](https://github.com/danny-avila/LibreChat/blob/f7777a2723e8e51f3ff464d4e672db46905964a5/api/server/routes/files/multer.js#L74))
- `api/server/routes/files/index.js:26` sha256 c91c90307a68485e5ef36d3f8d461642b12bcfafef5f2a25dc7a19e218627ec4 ([open](https://github.com/danny-avila/LibreChat/blob/f7777a2723e8e51f3ff464d4e672db46905964a5/api/server/routes/files/index.js#L26))
- `api/server/routes/files/index.js:19` sha256 ace3d5b1ff0decf94cdaf2f45165e1ce09babc2502ce8dd810c446650f2479f0 ([open](https://github.com/danny-avila/LibreChat/blob/f7777a2723e8e51f3ff464d4e672db46905964a5/api/server/routes/files/index.js#L19))
- `api/server/routes/files/index.js:14` sha256 98c4573938616beaf60f82c324ae1f6c275b6a4b1122923b28fa0dfe962fc855 ([open](https://github.com/danny-avila/LibreChat/blob/f7777a2723e8e51f3ff464d4e672db46905964a5/api/server/routes/files/index.js#L14))
- `api/package.json:89` sha256 1c46f59524561dfd788f5b25d89cd6ed1a27477ac873c3d0437f8b9702ad018b ([open](https://github.com/danny-avila/LibreChat/blob/f7777a2723e8e51f3ff464d4e672db46905964a5/api/package.json#L89))
