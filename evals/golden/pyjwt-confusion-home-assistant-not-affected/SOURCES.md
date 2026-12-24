# pyjwt-confusion-home-assistant-not-affected

- Advisory: https://osv.dev/vulnerability/GHSA-ffqj-6fqr-9h24
- Repo: https://github.com/home-assistant/core at commit `58c6702080be0ba9d70c116249c79c5179e01ec8`
- Status: see `approved.json`; not listed there means waiting for Rudra's review
- KEV: CVE-2022-29217 not listed (checked 2026-12-24, https://github.com/cisagov/kev-data/blob/2907ab2297f5f3350e92cc0e1359bcc703371a57/known_exploited_vulnerabilities.json)

## Why
Not affected, although the version is in range and logins depend on it. The attack signs a
token with a public key that the server also accepts as a shared secret. It needs a public key
as the key. Three of the four checks accept HS256 only, with a random secret made by the
server. The fourth, in `html5/notify.py`, accepts ES256 and HS256, which looks like the flaw.
But its key is the `auth` value of a browser's push subscription, a shared secret that
Home Assistant also signs with. No check uses a public key, so there is nothing to confuse.

## Real fix
None needed for this advisory.

## Doubts
Two calls decode with `verify=False`. They only read which key to look up, and the real check
follows. Read: every use of `jwt` under `homeassistant/` at this commit. Not read: the code
of its dependencies.

## Lines
- `requirements.txt:13` sha256 b58cfbb2aa1ae96099a7ca3a3e124e5bb1a782cf6bb592dfff61a232cde8be04 ([open](https://github.com/home-assistant/core/blob/58c6702080be0ba9d70c116249c79c5179e01ec8/requirements.txt#L13))
- `homeassistant/auth/__init__.py:472` sha256 e11d295cc837dbf2cb19877d8aae3d7a38547e0749b4deaf485d60a1217a29cb ([open](https://github.com/home-assistant/core/blob/58c6702080be0ba9d70c116249c79c5179e01ec8/homeassistant/auth/__init__.py#L472))
- `homeassistant/components/html5/notify.py:325` sha256 578c76eddfb2acd458143b66919e52662bc65df1d9945ab2c6fd04d672ac087e ([open](https://github.com/home-assistant/core/blob/58c6702080be0ba9d70c116249c79c5179e01ec8/homeassistant/components/html5/notify.py#L325))
- `homeassistant/components/html5/notify.py:323` sha256 e5cb4e1321667fc9218bf70ca290c286ebc2adb2228e6aa7129a92520e8522f8 ([open](https://github.com/home-assistant/core/blob/58c6702080be0ba9d70c116249c79c5179e01ec8/homeassistant/components/html5/notify.py#L323))
- `homeassistant/auth/models.py:104` sha256 270694295e2f788387b74e9498c19de416dd6d0fe2ca460c3dde5f94ee383769 ([open](https://github.com/home-assistant/core/blob/58c6702080be0ba9d70c116249c79c5179e01ec8/homeassistant/auth/models.py#L104))
- `homeassistant/components/http/auth.py:81` sha256 ed91c84a2ae6e741a46100bfe3b2b9b3e47ecdc3b6b88b069a47f0f1470e1389 ([open](https://github.com/home-assistant/core/blob/58c6702080be0ba9d70c116249c79c5179e01ec8/homeassistant/components/http/auth.py#L81))
- `homeassistant/components/http/auth.py:29` sha256 2596e3f0a4a82dd301bd9717f2a0c9dee9220120e2f58caba7e580edd56111f8 ([open](https://github.com/home-assistant/core/blob/58c6702080be0ba9d70c116249c79c5179e01ec8/homeassistant/components/http/auth.py#L29))
- `homeassistant/helpers/config_entry_oauth2_flow.py:497` sha256 a44b6dfaf9ff9b8acd69b7cc3d157b6bd8eac9c31160fb1e920fbc132fc81a76 ([open](https://github.com/home-assistant/core/blob/58c6702080be0ba9d70c116249c79c5179e01ec8/homeassistant/helpers/config_entry_oauth2_flow.py#L497))
- `homeassistant/helpers/config_entry_oauth2_flow.py:486` sha256 6f5767faee2feff681392cffc50e608854676ee071f4baf36e6c14dc3657bcab ([open](https://github.com/home-assistant/core/blob/58c6702080be0ba9d70c116249c79c5179e01ec8/homeassistant/helpers/config_entry_oauth2_flow.py#L486))
- `homeassistant/components/html5/notify.py:559` sha256 0160d546b814d55793c2bda23750a0d837f8c834d27d0a10b2cc37c1a1bc9139 ([open](https://github.com/home-assistant/core/blob/58c6702080be0ba9d70c116249c79c5179e01ec8/homeassistant/components/html5/notify.py#L559))
