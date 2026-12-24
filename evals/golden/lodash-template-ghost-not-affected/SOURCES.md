# lodash-template-ghost-not-affected

- Advisory: https://osv.dev/vulnerability/GHSA-35jh-r3h4-6jhm
- Repo: https://github.com/TryGhost/Ghost at commit `93bf807419f3526d22ebe1cc53f2e0f0ce245cff`
- Status: see `approved.json`; not listed there means waiting for Rudra's review
- KEV: CVE-2021-23337 not listed (checked 2026-12-24, https://github.com/cisagov/kev-data/blob/2907ab2297f5f3350e92cc0e1359bcc703371a57/known_exploited_vulnerabilities.json)

## Why
Not affected, although the version is in range and the vulnerable function is called. The flaw
runs code hidden in the template text or in the options given to `_.template`. Ghost calls it
in five places. Four use a fixed text written in the code. The fifth reads a mail template
from Ghost's own folder, under a name fixed by the caller. No call passes options, and the one
setting it changes is a fixed pattern. What users write goes in later, as data.

## Real fix
None needed for this advisory.

## Doubts
Read: every `_.template` in the repo outside tests. The two older copies of lodash belong to
dependencies, whose code was not read. The admin screen is a separate repo and is not part of
this answer. `repo.json` lists the calls of `_.template` only, not the hundreds of other lodash
calls. The one in `mail/utils.js` was added by hand: our twin's parser does not follow
`require('lodash').runInContext()`.

## Lines
- `yarn.lock:6004` sha256 feb8621dcbeef5f54002e4184b4640efc7baab3f7569f5a25a81ebe22ad565f8 ([open](https://github.com/TryGhost/Ghost/blob/93bf807419f3526d22ebe1cc53f2e0f0ce245cff/yarn.lock#L6004))
- `core/server/services/mail/utils.js:23` sha256 f00f4ef991d72bf061394fd7b91805a4d440e3e0a2e7b7e2c2290f01b6bf961d ([open](https://github.com/TryGhost/Ghost/blob/93bf807419f3526d22ebe1cc53f2e0f0ce245cff/core/server/services/mail/utils.js#L23))
- `core/server/services/mail/utils.js:20` sha256 9992c03d8ebbfee74f367a0f456336b2e4c67fe53ab2b78f4fb4042f5419229d ([open](https://github.com/TryGhost/Ghost/blob/93bf807419f3526d22ebe1cc53f2e0f0ce245cff/core/server/services/mail/utils.js#L20))
- `core/frontend/services/themes/handlebars/template.js:28` sha256 2293fff645ae0f022be6069d842378905bb348da8c72dac65b795aa59bfea643 ([open](https://github.com/TryGhost/Ghost/blob/93bf807419f3526d22ebe1cc53f2e0f0ce245cff/core/frontend/services/themes/handlebars/template.js#L28))
- `yarn.lock:6005` sha256 d2699037d8f4229647e87515de5068359dbe45acc77072dcd496cda374652474 ([open](https://github.com/TryGhost/Ghost/blob/93bf807419f3526d22ebe1cc53f2e0f0ce245cff/yarn.lock#L6005))
- `core/server/services/mail/utils.js:24` sha256 bf946997bdded589d53402886aa6d6843d4708fa2ae1836d6dfa1617dd982c81 ([open](https://github.com/TryGhost/Ghost/blob/93bf807419f3526d22ebe1cc53f2e0f0ce245cff/core/server/services/mail/utils.js#L24))
- `core/server/services/mail/utils.js:9` sha256 57dd5f6f0818b344708bd5d0bc656cd774e96d6637c90b321005afcef8984459 ([open](https://github.com/TryGhost/Ghost/blob/93bf807419f3526d22ebe1cc53f2e0f0ce245cff/core/server/services/mail/utils.js#L9))
- `core/frontend/services/themes/handlebars/template.js:27` sha256 4d3fd508d99d64d60f0cec1ef594a2c2a00d7290c574cce8584d51581639ca2e ([open](https://github.com/TryGhost/Ghost/blob/93bf807419f3526d22ebe1cc53f2e0f0ce245cff/core/frontend/services/themes/handlebars/template.js#L27))
- `core/frontend/services/themes/handlebars/template.js:29` sha256 3bfa173eba21eafbabaee07cd15ac65c409de7b066dcf76f44dcc59dbb4993c6 ([open](https://github.com/TryGhost/Ghost/blob/93bf807419f3526d22ebe1cc53f2e0f0ce245cff/core/frontend/services/themes/handlebars/template.js#L29))
- `core/frontend/services/themes/handlebars/template.js:30` sha256 97c34f1c69f889763c6d29175f4a9f34fc4644793ad0b286de953b851975a49e ([open](https://github.com/TryGhost/Ghost/blob/93bf807419f3526d22ebe1cc53f2e0f0ce245cff/core/frontend/services/themes/handlebars/template.js#L30))
- `core/server/services/auth/passwordreset.js:146` sha256 1268a2d315e0f7ed440218222450800477242b1235897df156b584d7864a24f4 ([open](https://github.com/TryGhost/Ghost/blob/93bf807419f3526d22ebe1cc53f2e0f0ce245cff/core/server/services/auth/passwordreset.js#L146))
