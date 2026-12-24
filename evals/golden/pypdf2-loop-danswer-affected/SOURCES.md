# pypdf2-loop-danswer-affected

- Advisory: https://osv.dev/vulnerability/GHSA-4vvm-4w3v-6mr8
- Repo: https://github.com/onyx-dot-app/onyx at commit `6a449f1fb1aade4852c014f1b9ec286393f35f3c`
- Status: see `approved.json`; not listed there means waiting for Rudra's review
- KEV: CVE-2023-36464 not listed (checked 2026-12-24, https://github.com/cisagov/kev-data/blob/2907ab2297f5f3350e92cc0e1359bcc703371a57/known_exploited_vulnerabilities.json)

## Why
Affected. A crafted PDF makes PyPDF2 loop for ever when its text is extracted. Danswer pins
3.0.1, the last release of PyPDF2, and it is in range. The web connector downloads every PDF
it finds on a site and calls `extract_text` on each page, so whoever controls a PDF on an
indexed site controls the input. The `try` around it does not help: a loop raises nothing.

## Real fix
The next commit, `2037e1149588`, replaced PyPDF2 with pypdf 3.16.4.

## Doubts
An administrator chooses which sites are indexed. The project is now called Onyx; the old
code is in the same repo. The fix is a different package, so "upgrade PyPDF2" is a wrong answer.

## Lines
- `backend/requirements/default.txt:36` sha256 b329c1fbcb0a65e45259d0bc44a009ff87b81b1c2667b436750aa47af8954ec0 ([open](https://github.com/onyx-dot-app/onyx/blob/6a449f1fb1aade4852c014f1b9ec286393f35f3c/backend/requirements/default.txt#L36))
- `backend/danswer/connectors/web/connector.py:185` sha256 ed3914d707ae9402a5e0b9c0212fcc55948c2ee64addb47317bae5aa6321ab04 ([open](https://github.com/onyx-dot-app/onyx/blob/6a449f1fb1aade4852c014f1b9ec286393f35f3c/backend/danswer/connectors/web/connector.py#L185))
- `backend/danswer/connectors/web/connector.py:188` sha256 7e268a84c8a8339f56b5ad8729edb4e7b4a0a8c9b230464ba0897679289bc18a ([open](https://github.com/onyx-dot-app/onyx/blob/6a449f1fb1aade4852c014f1b9ec286393f35f3c/backend/danswer/connectors/web/connector.py#L188))
- `backend/danswer/connectors/web/connector.py:184` sha256 c55013d30a8caf9e151491f404071d4aa00304f22ad2ca2332ea355aa243008e ([open](https://github.com/onyx-dot-app/onyx/blob/6a449f1fb1aade4852c014f1b9ec286393f35f3c/backend/danswer/connectors/web/connector.py#L184))
- `backend/danswer/connectors/file/connector.py:52` sha256 827f11fcb9b13b3c5018fa0db47e15dc5a8eb50e7f1f9756969c21b0cd7e42e8 ([open](https://github.com/onyx-dot-app/onyx/blob/6a449f1fb1aade4852c014f1b9ec286393f35f3c/backend/danswer/connectors/file/connector.py#L52))
- `backend/danswer/connectors/file/connector.py:55` sha256 9e0ac9b5b62fa2fdc399f750c0af30d8936ec4ede18b0e80e5666f6e6226e153 ([open](https://github.com/onyx-dot-app/onyx/blob/6a449f1fb1aade4852c014f1b9ec286393f35f3c/backend/danswer/connectors/file/connector.py#L55))
