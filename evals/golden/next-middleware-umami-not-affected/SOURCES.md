# next-middleware-umami-not-affected

- Advisory: https://osv.dev/vulnerability/GHSA-f82v-jwr5-mffw
- Repo: https://github.com/umami-software/umami at commit `38ab6851435322495a67068d7c798a92be1fef66`
- Status: see `approved.json`; not listed there means waiting for Rudra's review
- KEV: CVE-2025-29927 listed 2026-12-16 (checked 2026-12-24, https://github.com/cisagov/kev-data/blob/2907ab2297f5f3350e92cc0e1359bcc703371a57/known_exploited_vulnerabilities.json)

## Why
Not affected, although the version is in range and the Docker image does use middleware. The flaw
skips the middleware, which matters when it checks who may enter. Umami's middleware only gives two
addresses another name. Logins are checked later, in the code that handles each request. Same
advisory as `next-middleware-shop-dashboard-affected`, with the opposite answer.

## Real fix
None needed for this advisory. The version moved to 15.3.1 in v2.18.0 anyway.

## Doubts
The middleware is not where Next.js looks for it: the Dockerfile copies it into `src`. An answer
that says "there is no middleware" is right only outside Docker. Read: every use of `next/server`
and the function that checks logins. Not read: whether every single API route calls it; a route
that does not is a different flaw, because no middleware protects it either way.

## Lines
- `yarn.lock:8157` sha256 85ada49c73e8a0ec79e6f9f5543c01ce4d21b8d32f471cb514633e7250889c62 ([open](https://github.com/umami-software/umami/blob/38ab6851435322495a67068d7c798a92be1fef66/yarn.lock#L8157))
- `docker/middleware.js:16` sha256 7aa0cf683cef9bb16e65359d47180d818448585e4db0a144f30062935fda5080 ([open](https://github.com/umami-software/umami/blob/38ab6851435322495a67068d7c798a92be1fef66/docker/middleware.js#L16))
- `docker/middleware.js:31` sha256 7aa0cf683cef9bb16e65359d47180d818448585e4db0a144f30062935fda5080 ([open](https://github.com/umami-software/umami/blob/38ab6851435322495a67068d7c798a92be1fef66/docker/middleware.js#L31))
- `Dockerfile:16` sha256 5bef8088aa711eab6b593e7fc3bfdbacb9f27a3c79f06925b0bf4f98d123fc4e ([open](https://github.com/umami-software/umami/blob/38ab6851435322495a67068d7c798a92be1fef66/Dockerfile#L16))
- `src/lib/request.ts:50` sha256 9855ff8fd0045013fbbd2aa19d5ecddcb9ceb067612888e82e43234416f570ec ([open](https://github.com/umami-software/umami/blob/38ab6851435322495a67068d7c798a92be1fef66/src/lib/request.ts#L50))
