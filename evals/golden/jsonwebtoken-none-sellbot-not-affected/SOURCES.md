# jsonwebtoken-none-sellbot-not-affected

- Advisory: https://osv.dev/vulnerability/GHSA-qwph-4952-7xr6
- Repo: https://github.com/godaddy/sellbot at commit `97186b5a03cb864927bf32f98853d0ba850fa388`
- Status: see `approved.json`; not listed there means waiting for Rudra's review
- KEV: CVE-2022-23540 not listed (checked 2026-12-24, https://github.com/cisagov/kev-data/blob/2907ab2297f5f3350e92cc0e1359bcc703371a57/known_exploited_vulnerabilities.json)

## Why
Not affected, although the version is in range. The only verify call names one algorithm,
RS256, and the function stops before it when the public key is missing. The advisory needs
no algorithms and an empty key; here both are ruled out.

## Real fix
None needed for this advisory.

## Doubts
The `poynt` package brings its own copy, 9.0.3, which is outside the range.

## Lines
- `package-lock.json:680` sha256 be1e484bfb89481cc6e92ed59e1850b5a8217450c6f75dbd45e321a0caa9c782 ([open](https://github.com/godaddy/sellbot/blob/97186b5a03cb864927bf32f98853d0ba850fa388/package-lock.json#L680))
- `routes/link.js:41` sha256 04f85f0ace802ae778b51979ed7d98cf82d1044f422f103925919c6023633178 ([open](https://github.com/godaddy/sellbot/blob/97186b5a03cb864927bf32f98853d0ba850fa388/routes/link.js#L41))
- `routes/link.js:47` sha256 6220c3fb73b8b5cc370ac40ebea9bbc474d070637fee6b4fdb70e284fe36ca15 ([open](https://github.com/godaddy/sellbot/blob/97186b5a03cb864927bf32f98853d0ba850fa388/routes/link.js#L47))
- `routes/link.js:37` sha256 5ddedd3b4466f1a765aef8ef7a71a1dc8ac00e138345c046cc53455d319736ca ([open](https://github.com/godaddy/sellbot/blob/97186b5a03cb864927bf32f98853d0ba850fa388/routes/link.js#L37))
- `routes/link.js:38` sha256 6891de142cd7aee37e6139a903ae9e490a121038726f01658e6f07b6be640b5b ([open](https://github.com/godaddy/sellbot/blob/97186b5a03cb864927bf32f98853d0ba850fa388/routes/link.js#L38))
