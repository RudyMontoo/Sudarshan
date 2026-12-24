# ws-headers-chrome-remote-interface-not-affected

- Advisory: https://osv.dev/vulnerability/GHSA-3h5v-q93c-6h6q
- Repo: https://github.com/cyrus-and/chrome-remote-interface at commit `294ce8c1b5b76981397110847733fb5413e7acf0`
- Status: see `approved.json`; not listed there means waiting for Rudra's review
- KEV: CVE-2024-37890 not listed (checked 2026-12-24, https://github.com/cisagov/kev-data/blob/2907ab2297f5f3350e92cc0e1359bcc703371a57/known_exploited_vulnerabilities.json)

## Why
Not affected, although the version is in range. The flaw crashes a ws server. This library is
only a client: its one use of ws opens a connection to Chrome. It never creates a server, in
the library, the command line tool or the tests. Same advisory as
`ws-headers-node-red-affected`, with the opposite answer.

## Real fix
None needed for this advisory. The lock moved to ws 7.5.10 in v0.33.1 anyway.

## Doubts
A program that uses this library shares its copy of ws and could open a server with it. That
would be a finding about that program. `lib/websocket-wrapper.js` uses the browser's own
WebSocket, not this package. The call site was added by hand, because our twin's parser does
not count `new X(...)` as a call; `ws.WebSocket` names the class that the package exports.

## Lines
- `package-lock.json:5020` sha256 2e7ee74ddc316f59d944075033085192c69c0c62073445d0266b15ab4e039f09 ([open](https://github.com/cyrus-and/chrome-remote-interface/blob/294ce8c1b5b76981397110847733fb5413e7acf0/package-lock.json#L5020))
- `lib/chrome.js:8` sha256 6a052064ca0578e0945559a808bae059fe603e6b1326ae9a25ed645f424238f6 ([open](https://github.com/cyrus-and/chrome-remote-interface/blob/294ce8c1b5b76981397110847733fb5413e7acf0/lib/chrome.js#L8))
- `lib/chrome.js:224` sha256 2583869b5886e7c75f4b36923850164c66d72b3d949d021ae5c09e1b9b25ea77 ([open](https://github.com/cyrus-and/chrome-remote-interface/blob/294ce8c1b5b76981397110847733fb5413e7acf0/lib/chrome.js#L224))
