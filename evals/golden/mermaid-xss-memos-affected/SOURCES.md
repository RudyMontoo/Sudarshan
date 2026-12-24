# mermaid-xss-memos-affected

- Advisory: https://osv.dev/vulnerability/GHSA-7rqq-prvp-x9jh
- Repo: https://github.com/usememos/memos at commit `c3d4f8e9d1f74eb29143f52bb0c2e5e9027c07e5`
- Status: see `approved.json`; not listed there means waiting for Rudra's review
- KEV: CVE-2025-54881 not listed (checked 2026-12-25, https://github.com/cisagov/kev-data/blob/2907ab2297f5f3350e92cc0e1359bcc703371a57/known_exploited_vulnerabilities.json)

## Why
Affected. Memos is a notes app where people can read each other's notes. A note may hold a diagram as
text, and Memos hands that text to mermaid in the reader's browser, with mermaid's default settings. In
11.9.0 a crafted label in a sequence diagram can run the writer's script in the reader's browser. Memos
cleans HTML blocks before showing them, but not diagrams.

## Real fix
Release v0.25.2 has mermaid 11.11.0 in `web/pnpm-lock.yaml`.

## Doubts
The attacker needs an account that can write notes, and somebody must open the note. I did not try the
attack. The upgrade in v0.25.2 may have been routine; I found no note that names this flaw.
Our own scan finds no call here, because the file loads mermaid with `await import(...)` inside a function.
Both calls were added by hand.

## Lines
- `web/pnpm-lock.yaml:2802` sha256 7d2e09f4c3ab6f410e7aa24da1571fefaaabe3925481a200517dd79688bb5d46 ([open](https://github.com/usememos/memos/blob/c3d4f8e9d1f74eb29143f52bb0c2e5e9027c07e5/web/pnpm-lock.yaml#L2802))
- `web/package.json:43` sha256 78c206e132a22d001d89c586bc3fe46069b4146f25b6b7a3ca8d2644b9fd0a1c ([open](https://github.com/usememos/memos/blob/c3d4f8e9d1f74eb29143f52bb0c2e5e9027c07e5/web/package.json#L43))
- `web/src/components/MemoContent/CodeBlock.tsx:87` sha256 a2864d07af255a9329b9acb628942dcd5442ac068bc1d1c71c90d38093097d60 ([open](https://github.com/usememos/memos/blob/c3d4f8e9d1f74eb29143f52bb0c2e5e9027c07e5/web/src/components/MemoContent/CodeBlock.tsx#L87))
- `web/src/components/MemoContent/MermaidBlock.tsx:12` sha256 476839c9e3b9c94abdf4ddf97168e2fb4f42e13beee1457fe4c11518ce92c413 ([open](https://github.com/usememos/memos/blob/c3d4f8e9d1f74eb29143f52bb0c2e5e9027c07e5/web/src/components/MemoContent/MermaidBlock.tsx#L12))
- `web/src/components/MemoContent/MermaidBlock.tsx:13` sha256 46d5ae8cf47b055e1f7d61745e011475a5d0a2912b02ab017c0029203e028436 ([open](https://github.com/usememos/memos/blob/c3d4f8e9d1f74eb29143f52bb0c2e5e9027c07e5/web/src/components/MemoContent/MermaidBlock.tsx#L13))
- `web/src/components/MemoContent/MermaidBlock.tsx:15` sha256 3c4f5be4e4387b7dbed36941e7cd8ff7d744bf221e06cb60fbecbd673877b98d ([open](https://github.com/usememos/memos/blob/c3d4f8e9d1f74eb29143f52bb0c2e5e9027c07e5/web/src/components/MemoContent/MermaidBlock.tsx#L15))
