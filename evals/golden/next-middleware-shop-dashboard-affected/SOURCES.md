# next-middleware-shop-dashboard-affected

- Advisory: https://osv.dev/vulnerability/GHSA-f82v-jwr5-mffw
- Repo: https://github.com/WebDevSimplified/next-js-ecommerce-dashboard-charts at commit `85e6f0cda4a6d2d98a97edabf22a39a7959196f8`
- Status: see `approved.json`; not listed there means waiting for Rudra's review
- KEV: CVE-2025-29927 listed 2026-12-16 (checked 2026-12-24, https://github.com/cisagov/kev-data/blob/2907ab2297f5f3350e92cc0e1359bcc703371a57/known_exploited_vulnerabilities.json)

## Why
Affected. A request with a special header makes these versions of Next.js skip the middleware. This
shop checks the administrator's password in the middleware and nowhere else: the admin pages read
the database directly. So anyone can open the customer list and the sales pages without a password.

## Real fix
The repo was not changed; it is the code of a course.

## Doubts
Hosting on Vercel blocks the attack, and the README's standard text names Vercel. But the shop saves
its product files on the server's own disk, which does not fit Vercel, and the advisory is about the
code, not the host. It is teaching code, so few real shops may run it. One call is left out of
`repo.json`: `src/lib/cache.ts:10` calls `unstable_cache` under another name, which our test of the
cited lines cannot match. It only caches data and has no part in this flaw.

## Lines
- `package-lock.json:6624` sha256 2293b07e8b0794ab43dea336512c83550663b8a5a642c24ba97d8a55848c3af9 ([open](https://github.com/WebDevSimplified/next-js-ecommerce-dashboard-charts/blob/85e6f0cda4a6d2d98a97edabf22a39a7959196f8/package-lock.json#L6624))
- `src/middleware.ts:5` sha256 fbaeb266398113a8ed65b68b9c7649bc735ec513f8146562afade22fc10f7143 ([open](https://github.com/WebDevSimplified/next-js-ecommerce-dashboard-charts/blob/85e6f0cda4a6d2d98a97edabf22a39a7959196f8/src/middleware.ts#L5))
- `src/middleware.ts:33` sha256 dfe2ec1c9817dea7204e2e26e9b068abb07dd9989406c61647d60bc5d3ca778d ([open](https://github.com/WebDevSimplified/next-js-ecommerce-dashboard-charts/blob/85e6f0cda4a6d2d98a97edabf22a39a7959196f8/src/middleware.ts#L33))
- `src/app/admin/users/page.tsx:41` sha256 08d27406c16aee694eaaa800c05568f83034fd982397b27a1801a6a45f9fcec9 ([open](https://github.com/WebDevSimplified/next-js-ecommerce-dashboard-charts/blob/85e6f0cda4a6d2d98a97edabf22a39a7959196f8/src/app/admin/users/page.tsx#L41))
- `src/app/admin/users/page.tsx:21` sha256 31b4143403d14830e9eff5adacc9051063c13f22e8cf1dfd132346ac671868a6 ([open](https://github.com/WebDevSimplified/next-js-ecommerce-dashboard-charts/blob/85e6f0cda4a6d2d98a97edabf22a39a7959196f8/src/app/admin/users/page.tsx#L21))
- `src/app/admin/_actions/products.ts:32` sha256 0c8978857bd52662f09c5340df8d1d49ee105e675ae067ae7586dd2f6da9e8d5 ([open](https://github.com/WebDevSimplified/next-js-ecommerce-dashboard-charts/blob/85e6f0cda4a6d2d98a97edabf22a39a7959196f8/src/app/admin/_actions/products.ts#L32))
