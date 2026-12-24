# ecdsa-timing-fastapi-template-not-affected

- Advisory: https://osv.dev/vulnerability/GHSA-wj6h-64fc-37mp
- Repo: https://github.com/fastapi/full-stack-fastapi-template at commit `1b8b78415f0b2397bbd10b73caaf44c01299b969`
- Status: see `approved.json`; not listed there means waiting for Rudra's review
- KEV: CVE-2024-23342 not listed (checked 2026-12-25, https://github.com/cisagov/kev-data/blob/2907ab2297f5f3350e92cc0e1359bcc703371a57/known_exploited_vulnerabilities.json)

## Why
Not affected. The repo never asks for `ecdsa`; python-jose brings it in. The flaw leaks the private key
while *signing* with that kind of key. This repo signs its login tokens with HS256, which uses one shared
secret and no such key at all. All four calls that make or read a token say HS256.

No fixed version exists, and the makers say none is planned, so "just upgrade" would be wrong too.

## Real fix
Nothing to do. No fixed version exists. The maintainers later moved from python-jose to PyJWT, which
takes `ecdsa` out, in [this change](https://github.com/fastapi/full-stack-fastapi-template/commit/ef1f64b8f52c).

## Doubts
This is a starting point that people copy. Someone who changes HS256 to ES256 still does not reach the
flaw, because the repo installs python-jose with `cryptography`, which then does the signing.
python-jose 3.3.0 has flaws of its own; they are other events.

## Lines
- `backend/poetry.lock:501` sha256 c79d3ad7bfbad0dc8e3f97ba0d3c025bded3ad2f1c5c0ec76fad9487de965647 ([open](https://github.com/fastapi/full-stack-fastapi-template/blob/1b8b78415f0b2397bbd10b73caaf44c01299b969/backend/poetry.lock#L501))
- `backend/poetry.lock:1549` sha256 63229405d91eec99a4d47e90a3cecfa960202916b8e44e79e561818f6b200536 ([open](https://github.com/fastapi/full-stack-fastapi-template/blob/1b8b78415f0b2397bbd10b73caaf44c01299b969/backend/poetry.lock#L1549))
- `backend/pyproject.toml:21` sha256 ebae0506ff9490a2d12eecfce17ec1ccf91ad3e63c8e815292d546e030f94bf7 ([open](https://github.com/fastapi/full-stack-fastapi-template/blob/1b8b78415f0b2397bbd10b73caaf44c01299b969/backend/pyproject.toml#L21))
- `backend/app/core/security.py:12` sha256 df85e56baae45065f204101fdd89c1b8e1b7e9eda1e1afe12058d056a4f077c7 ([open](https://github.com/fastapi/full-stack-fastapi-template/blob/1b8b78415f0b2397bbd10b73caaf44c01299b969/backend/app/core/security.py#L12))
- `backend/app/core/security.py:18` sha256 f470ff95067caeb764d4f512a49de7d7264b8f888d8353f34f28ca56758bb9d7 ([open](https://github.com/fastapi/full-stack-fastapi-template/blob/1b8b78415f0b2397bbd10b73caaf44c01299b969/backend/app/core/security.py#L18))
- `backend/app/api/deps.py:32` sha256 67e0da55a97217eb33f55b9f61b34a72dc2264e8b8cea633ee9ab43354a805ad ([open](https://github.com/fastapi/full-stack-fastapi-template/blob/1b8b78415f0b2397bbd10b73caaf44c01299b969/backend/app/api/deps.py#L32))
- `backend/app/utils.py:106` sha256 a9918ff46700b77fc1b383eda92e34a2e25a19f134db3c5a85070fb45e194ffb ([open](https://github.com/fastapi/full-stack-fastapi-template/blob/1b8b78415f0b2397bbd10b73caaf44c01299b969/backend/app/utils.py#L106))
- `backend/app/utils.py:113` sha256 3cb20cd564fd43ae73d49927733d8b3838232d464ba64e10fe74de52491c8b54 ([open](https://github.com/fastapi/full-stack-fastapi-template/blob/1b8b78415f0b2397bbd10b73caaf44c01299b969/backend/app/utils.py#L113))
