# ws-headers-node-red-affected

- Advisory: https://osv.dev/vulnerability/GHSA-3h5v-q93c-6h6q
- Repo: https://github.com/node-red/node-red at commit `29ed5b27925e51185098a7fe3180faa4c8a734d7`
- Status: see `approved.json`; not listed there means waiting for Rudra's review
- KEV: CVE-2024-37890 not listed (checked 2026-12-24, https://github.com/cisagov/kev-data/blob/2907ab2297f5f3350e92cc0e1359bcc703371a57/known_exploited_vulnerabilities.json)

## Why
Affected. A request with too many headers crashes a ws server. Node-RED pins exactly 7.5.6
and opens a ws server for its editor, which is on by default. The upgrade request goes to
`handleUpgrade` first; a login is only checked afterwards, over the open connection. So a
visitor who can reach the port needs no account.

## Real fix
The maintainers moved to ws 7.5.10 in releases 3.1.11 and 4.0.0; 3.1.10 still had 7.5.6.

## Doubts
No code here changes the two Node.js header limits the advisory gives as workarounds. An
operator could set them from outside, or switch the editor off. The WebSocket nodes open a
second server when a flow uses them; it is not needed for the answer. The call sites were
added by hand: our twin skips every folder named `node_modules`, and Node-RED keeps its own
code in one.

## Lines
- `packages/node_modules/@node-red/editor-api/package.json:35` sha256 8a6448c0a855dff594b2c2a2d92de8f3ef65fce0d8d6042811224701a978572d ([open](https://github.com/node-red/node-red/blob/29ed5b27925e51185098a7fe3180faa4c8a734d7/packages/node_modules/@node-red/editor-api/package.json#L35))
- `packages/node_modules/@node-red/editor-api/lib/editor/comms.js:201` sha256 691261e30c8c2df2909a5eeb010641d809b295127ddde4ac7d8504bb62657625 ([open](https://github.com/node-red/node-red/blob/29ed5b27925e51185098a7fe3180faa4c8a734d7/packages/node_modules/@node-red/editor-api/lib/editor/comms.js#L201))
- `packages/node_modules/@node-red/editor-api/lib/editor/comms.js:230` sha256 a19595b4d18730faaf4a1d085b6c2c5a39c9414ffbd53c0dc98b908d99fe3525 ([open](https://github.com/node-red/node-red/blob/29ed5b27925e51185098a7fe3180faa4c8a734d7/packages/node_modules/@node-red/editor-api/lib/editor/comms.js#L230))
- `packages/node_modules/@node-red/editor-api/lib/editor/comms.js:209` sha256 3cc0ac0a66a06e4ff48130200afe88e2617a129b8d79d8575f9b63c31044eb92 ([open](https://github.com/node-red/node-red/blob/29ed5b27925e51185098a7fe3180faa4c8a734d7/packages/node_modules/@node-red/editor-api/lib/editor/comms.js#L209))
- `packages/node_modules/@node-red/editor-api/lib/editor/comms.js:195` sha256 60135b10eae6dbc66a63ee02b503256a3d8054fc9d796240f1dc2fd309e418b1 ([open](https://github.com/node-red/node-red/blob/29ed5b27925e51185098a7fe3180faa4c8a734d7/packages/node_modules/@node-red/editor-api/lib/editor/comms.js#L195))
- `package.json:81` sha256 bc8618c36131366f552271d6c4a321b772aeeb069e92e042b84c1076e7ddede5 ([open](https://github.com/node-red/node-red/blob/29ed5b27925e51185098a7fe3180faa4c8a734d7/package.json#L81))
