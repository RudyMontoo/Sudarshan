# jinja2-sandbox-textgen-affected

- Advisory: https://osv.dev/vulnerability/GHSA-cpwx-vrp4-4pq7
- Repo: https://github.com/oobabooga/text-generation-webui at commit `9ac4d81c8bc8fd1d72817949be27e2b6cd7c7c40`
- Status: see `approved.json`; not listed there means waiting for Rudra's review
- KEV: CVE-2025-27516 not listed (checked 2026-12-25, https://github.com/cisagov/kev-data/blob/2907ab2297f5f3350e92cc0e1359bcc703371a57/known_exploited_vulnerabilities.json)

## Why
Affected. This program runs language models that people download. A model file carries a small template
that says how to lay out a chat. The program takes that template from the file and runs it in Jinja's
sandbox, which should keep it harmless. In 3.1.5 a template can break out of the sandbox and run any code.
So a bad model file is enough.

## Real fix
The maintainers moved to 3.1.6 in [this change](https://github.com/oobabooga/text-generation-webui/commit/a12e05d9c081), part of v2.6.

## Doubts
The advisory says "medium", and we follow it, although running code from a downloaded model is serious.
Some model formats can run code anyway, but GGUF files are meant to be safe to load. I did not try the
attack. The same version is pinned in nine requirements files; `repo.json` lists the main one.

## Lines
- `requirements.txt:8` sha256 c64551779f2eae13e76b3e07b79dd00cd4578f0f15db8c2d6e5e77ac8354abd9 ([open](https://github.com/oobabooga/text-generation-webui/blob/9ac4d81c8bc8fd1d72817949be27e2b6cd7c7c40/requirements.txt#L8))
- `modules/chat.py:14` sha256 14d8b1ce24c3694323fdedc98e7a9d5aa28b3ba0c81dcec7bdbaa7a0ba9113fe ([open](https://github.com/oobabooga/text-generation-webui/blob/9ac4d81c8bc8fd1d72817949be27e2b6cd7c7c40/modules/chat.py#L14))
- `modules/chat.py:38` sha256 61b7ca17caf34a27d9e359954a4729a3fffecac3f84f524191911df75a2153ee ([open](https://github.com/oobabooga/text-generation-webui/blob/9ac4d81c8bc8fd1d72817949be27e2b6cd7c7c40/modules/chat.py#L38))
- `modules/chat.py:99` sha256 afd3b609e0c445b26fe0c9c5969a9af9d2f8b6b91900cdd1e8043d7f3dde4287 ([open](https://github.com/oobabooga/text-generation-webui/blob/9ac4d81c8bc8fd1d72817949be27e2b6cd7c7c40/modules/chat.py#L99))
- `modules/chat.py:180` sha256 f66831ac0882e44a035191d59b77675a490f64bba2b239f418a456554ff1fae1 ([open](https://github.com/oobabooga/text-generation-webui/blob/9ac4d81c8bc8fd1d72817949be27e2b6cd7c7c40/modules/chat.py#L180))
- `modules/models_settings.py:67` sha256 e12718d94a6ac4bf44b570f06cf661933c954ea44e09977eb7aaeb7066ade8ee ([open](https://github.com/oobabooga/text-generation-webui/blob/9ac4d81c8bc8fd1d72817949be27e2b6cd7c7c40/modules/models_settings.py#L67))
- `modules/models_settings.py:80` sha256 12f016a88ef9bd5c94780b51069aa07cb3d489c44ddfcb77a7f24f2550998d47 ([open](https://github.com/oobabooga/text-generation-webui/blob/9ac4d81c8bc8fd1d72817949be27e2b6cd7c7c40/modules/models_settings.py#L80))
