# starlette-host-litellm-affected

- Advisory: https://osv.dev/vulnerability/GHSA-86qp-5c8j-p5mr
- Repo: https://github.com/BerriAI/litellm at commit `3d2b8fed3281f60fcf6908c43df7823d6966897d`
- Status: see `approved.json`; not listed there means waiting for Rudra's review
- KEV: CVE-2026-48710 listed 2026-09-02 (checked 2026-12-25, https://github.com/cisagov/kev-data/blob/2907ab2297f5f3350e92cc0e1359bcc703371a57/known_exploited_vulnerabilities.json)

## Why
Affected. Before 1.0.1, Starlette builds `request.url` from the `Host` header without checking it, so
a visitor can make `request.url.path` differ from the page that really answers. LiteLLM's proxy takes
the path from there and then compares it with a list of pages that need no key.

## Real fix
The maintainers published their own advisory, GHSA-4xpc-pv4p-pm3w, and fixed it in v1.84.0. They
changed the code to read `request.scope`; the lock still holds Starlette 0.50.0 there. So both a new
version and a code change are right answers.

## Doubts
LiteLLM's advisory says most installations are safe, because a proxy in front rejects such a header.
It rates the bypass critical; `severity` here follows the Starlette advisory, which says moderate.
`request.url` is not a call but a value that is read. It was added to `repo.json` by hand, because
the twin records calls only. Three other uses are left out, because Starlette's `Request` has
another name there and our test looks for the real one. They have no part in the flaw.

## Lines
- `uv.lock:7058` sha256 fbbd658b36aa89ea4da84b103c977206b2dbe8d274d91f88aec81dce9bbeaf20 ([open](https://github.com/BerriAI/litellm/blob/3d2b8fed3281f60fcf6908c43df7823d6966897d/uv.lock#L7058))
- `litellm/proxy/auth/auth_utils.py:314` sha256 faa5f04d984e75ee1e27d5cc0f49a8babea89dddf51093a1193a23d255cd40e5 ([open](https://github.com/BerriAI/litellm/blob/3d2b8fed3281f60fcf6908c43df7823d6966897d/litellm/proxy/auth/auth_utils.py#L314))
- `litellm/proxy/auth/auth_utils.py:316` sha256 de41cf4adb8394ab6554c37770cf14d0299d5a5468c895a7a3b9cc7f37f09f27 ([open](https://github.com/BerriAI/litellm/blob/3d2b8fed3281f60fcf6908c43df7823d6966897d/litellm/proxy/auth/auth_utils.py#L316))
- `litellm/proxy/auth/user_api_key_auth.py:1895` sha256 2fa4322c52ca3608997ec1ef9e11bd9b9159bedd652bfbd0739eb61dcf07a481 ([open](https://github.com/BerriAI/litellm/blob/3d2b8fed3281f60fcf6908c43df7823d6966897d/litellm/proxy/auth/user_api_key_auth.py#L1895))
- `litellm/proxy/auth/user_api_key_auth.py:688` sha256 a4a8dbbe32279d553729671a4e4d3db825863cc8c33c4a11ad37a6937c29ab45 ([open](https://github.com/BerriAI/litellm/blob/3d2b8fed3281f60fcf6908c43df7823d6966897d/litellm/proxy/auth/user_api_key_auth.py#L688))
