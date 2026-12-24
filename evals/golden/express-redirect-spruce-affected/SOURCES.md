# express-redirect-spruce-affected

- Advisory: https://osv.dev/vulnerability/GHSA-qw6h-vgh9-j6wx
- Repo: https://github.com/dan-divy/spruce at commit `230a94979617f3a11f2eae722ed6717ccfaeec7e`
- Status: see `approved.json`; not listed there means waiting for Rudra's review
- KEV: CVE-2024-43796 not listed (checked 2026-12-25, https://github.com/cisagov/kev-data/blob/2907ab2297f5f3350e92cc0e1359bcc703371a57/known_exploited_vulnerabilities.json)

## Why
Affected. Before 4.20.0, `res.redirect()` puts the address into a small page as a link, and a crafted
address can run a script there. Spruce passes `redirect_uri` from the web address straight to it
after login and after sign-up.

## Real fix
No fix was made in the repo.

## Doubts
The attack is hard: the victim must log in through a prepared link, the browser must not follow the
redirect, and the victim must click. That is why it is low. The same lines also send people to any
other site after login. That is a more practical problem and a different one: upgrading express does
not solve it. The two `redirect` calls were added to `repo.json` by hand: the twin does not follow
`res`.

## Lines
- `package-lock.json:721` sha256 f39eb081370310b89a2889b71cd08c7ccc8c062f372b267854ae98427495e9d1 ([open](https://github.com/dan-divy/spruce/blob/230a94979617f3a11f2eae722ed6717ccfaeec7e/package-lock.json#L721))
- `routes/auth.js:59` sha256 b4332cd967228c03b70fbab52602684c17b7d65ea4fb110b5552e4bef3257533 ([open](https://github.com/dan-divy/spruce/blob/230a94979617f3a11f2eae722ed6717ccfaeec7e/routes/auth.js#L59))
- `routes/auth.js:42` sha256 b4332cd967228c03b70fbab52602684c17b7d65ea4fb110b5552e4bef3257533 ([open](https://github.com/dan-divy/spruce/blob/230a94979617f3a11f2eae722ed6717ccfaeec7e/routes/auth.js#L42))
- `package.json:20` sha256 51f1e9b66b206e401386816f285138aae90f843910e04b6cafa7c892163a17c7 ([open](https://github.com/dan-divy/spruce/blob/230a94979617f3a11f2eae722ed6717ccfaeec7e/package.json#L20))
