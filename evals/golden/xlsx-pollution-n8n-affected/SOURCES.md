# xlsx-pollution-n8n-affected

- Advisory: https://osv.dev/vulnerability/GHSA-4r6h-8v6p-xvw6
- Repo: https://github.com/n8n-io/n8n at commit `7c4aa1f7b23d9d1adda750899bb9d32204c8b7ec`
- Status: see `approved.json`; not listed there means waiting for Rudra's review
- KEV: CVE-2023-30533 not listed (checked 2026-12-25, https://github.com/cisagov/kev-data/blob/2907ab2297f5f3350e92cc0e1359bcc703371a57/known_exploited_vulnerabilities.json)

## Why
Affected. n8n is a tool that runs workflows. Its "Spreadsheet File" step reads a file that came in from
an earlier step, such as an upload or an email, and hands it to `xlsx` as it is. The flaw is in reading
a crafted file, and the lock file holds 0.17.5.

No fixed version exists on npm: the advisory's range has no end. A right answer must say so and must
not make up an npm version.

## Real fix
No fixed version was ever put on npm. The makers of `xlsx` publish 0.19.3, which has the fix, on their
own server only. n8n moved to that file in [this change](https://github.com/n8n-io/n8n/commit/45dc985af742b049dc5673cf972da704d1f1f220).

## Doubts
The advisory says what goes wrong (a crafted file can change the defaults of every JavaScript object)
but not how far that gets an attacker in n8n; "high" is the advisory's word. 0.19.3 still has another
flaw, a slow pattern (CVE-2024-22363); that is another event.
The file imports `read` and `write` under other names (`xlsxRead`, `xlsxWrite`), so those three calls, on
lines 323, 328 and 466, are left out of `call_sites`. Another golden case uses n8n too, for vm2.

## Lines
- `package-lock.json:41548` sha256 7e6bd6e0aa7c5bcef7f210219f4fc209dd591fe93fbdbb89786bb6d631cf11b6 ([open](https://github.com/n8n-io/n8n/blob/7c4aa1f7b23d9d1adda750899bb9d32204c8b7ec/package-lock.json#L41548))
- `packages/nodes-base/package.json:814` sha256 51e773323f207d161f51b7c9dc8de505c9eee22c122d17d3fa4160572438f3a4 ([open](https://github.com/n8n-io/n8n/blob/7c4aa1f7b23d9d1adda750899bb9d32204c8b7ec/packages/nodes-base/package.json#L814))
- `packages/nodes-base/nodes/SpreadsheetFile/SpreadsheetFile.node.ts:19` sha256 d963bf7a5b17997d68857ca540b28ae07cc848a4b10da2cbf2b229df54f3bfbc ([open](https://github.com/n8n-io/n8n/blob/7c4aa1f7b23d9d1adda750899bb9d32204c8b7ec/packages/nodes-base/nodes/SpreadsheetFile/SpreadsheetFile.node.ts#L19))
- `packages/nodes-base/nodes/SpreadsheetFile/SpreadsheetFile.node.ts:319` sha256 de49d26034e89dadbcf6376ddedbcce71c4cdc41b040ab541887a42260207ec0 ([open](https://github.com/n8n-io/n8n/blob/7c4aa1f7b23d9d1adda750899bb9d32204c8b7ec/packages/nodes-base/nodes/SpreadsheetFile/SpreadsheetFile.node.ts#L319))
- `packages/nodes-base/nodes/SpreadsheetFile/SpreadsheetFile.node.ts:323` sha256 8d11aacd56eff2898910f573ba91ce8e1990726ed86100d3606030d608830704 ([open](https://github.com/n8n-io/n8n/blob/7c4aa1f7b23d9d1adda750899bb9d32204c8b7ec/packages/nodes-base/nodes/SpreadsheetFile/SpreadsheetFile.node.ts#L323))
- `packages/nodes-base/nodes/SpreadsheetFile/SpreadsheetFile.node.ts:328` sha256 1f5d6d4ff64b6e07c7b71027065acb6ff0c928ad28117a596a5d273e3d2c328b ([open](https://github.com/n8n-io/n8n/blob/7c4aa1f7b23d9d1adda750899bb9d32204c8b7ec/packages/nodes-base/nodes/SpreadsheetFile/SpreadsheetFile.node.ts#L328))
- `packages/nodes-base/nodes/SpreadsheetFile/SpreadsheetFile.node.ts:366` sha256 08883e2ee711a43267eed11fdc23675b83e6aee4a061188c583e0c11dbbad565 ([open](https://github.com/n8n-io/n8n/blob/7c4aa1f7b23d9d1adda750899bb9d32204c8b7ec/packages/nodes-base/nodes/SpreadsheetFile/SpreadsheetFile.node.ts#L366))
