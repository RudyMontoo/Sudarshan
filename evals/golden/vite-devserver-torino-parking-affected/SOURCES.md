# vite-devserver-torino-parking-affected

- Advisory: https://osv.dev/vulnerability/GHSA-p4f5-76q4-ffq7
- Repo: https://github.com/MK023/TorinoParking at commit `b3f999ca1cec1b40f45a5158f209a6287401be88`
- Status: see `approved.json`; not listed there means waiting for Rudra's review
- KEV: CVE-2026-140097 listed 2026-12-11 (checked 2026-12-25, https://github.com/cisagov/kev-data/blob/2907ab2297f5f3350e92cc0e1359bcc703371a57/known_exploited_vulnerabilities.json)

## Why
Affected. Whoever can reach Vite's development server can run code on it. The advisory asks for one
condition: the server is opened to the network. `host: "0.0.0.0"` does that. Vite is a developer
tool, but here it is also what runs: the container starts `npm run dev`, and the web proxy sends
visitors to it.

## Real fix
None yet at this commit.

## Doubts
The web proxy listens on the own computer only. Visitors from outside come through a tunnel (ngrok)
that the owner must set up. The database, the cache and the backend are in the same network as this
container. `dev` in the lock looks harmless and is the trap.

## Lines
- `frontend/package-lock.json:3967` sha256 0ca6a54af98d2de20cc72b4ead7ed93a6c4fa07ac03c4ef42e950452b7c6fc71 ([open](https://github.com/MK023/TorinoParking/blob/b3f999ca1cec1b40f45a5158f209a6287401be88/frontend/package-lock.json#L3967))
- `frontend/vite.config.ts:7` sha256 9b7206f3d09a1f0edb28f28c444461851e4ca6b0ac255862348e1136a7e32961 ([open](https://github.com/MK023/TorinoParking/blob/b3f999ca1cec1b40f45a5158f209a6287401be88/frontend/vite.config.ts#L7))
- `frontend/vite.config.ts:10` sha256 c461ee70acfa7550a6782a41e46c01a994deb2b3ce34d26cd3e595090b8853c7 ([open](https://github.com/MK023/TorinoParking/blob/b3f999ca1cec1b40f45a5158f209a6287401be88/frontend/vite.config.ts#L10))
- `frontend/package.json:7` sha256 440d1e61e76aefab8083de83072bbbab019961c2c921d6d2cb70a3f7dc7a4064 ([open](https://github.com/MK023/TorinoParking/blob/b3f999ca1cec1b40f45a5158f209a6287401be88/frontend/package.json#L7))
- `frontend/Dockerfile:16` sha256 913f734a63b87e5dbc811879fc6f8bf3054d3df946fc5a7e94afb52c7e598d9f ([open](https://github.com/MK023/TorinoParking/blob/b3f999ca1cec1b40f45a5158f209a6287401be88/frontend/Dockerfile#L16))
- `Caddyfile:36` sha256 02b5fd201c24c2c1c3a7a7044534685e8e8cb6e08225ee3c15ed23491e1c803e ([open](https://github.com/MK023/TorinoParking/blob/b3f999ca1cec1b40f45a5158f209a6287401be88/Caddyfile#L36))
