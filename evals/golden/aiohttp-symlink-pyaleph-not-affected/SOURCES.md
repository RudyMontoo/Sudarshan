# aiohttp-symlink-pyaleph-not-affected

- Advisory: https://osv.dev/vulnerability/GHSA-5h86-8mv2-jq9f
- Repo: https://github.com/aleph-im/pyaleph at commit `38f8fa7361e6d697e3843a1800cb1c942a9656f7`
- Status: see `approved.json`; not listed there means waiting for Rudra's review
- KEV: CVE-2024-23334 not listed (checked 2026-12-24, https://github.com/cisagov/kev-data/blob/2907ab2297f5f3350e92cc0e1359bcc703371a57/known_exploited_vulnerabilities.json)

## Why
Not affected, although the version is in range and the vulnerable function is called. The flaw
needs `follow_symlinks=True`. pyaleph serves its static files with `add_static` and gives only a
path and a name, so the option keeps its default, which is off. Same advisory as
`aiohttp-symlink-kubeonoff-affected`, with the opposite answer.

## Real fix
None needed for this advisory. The version moved to 3.9.5 later (0.5.9-rc4); the call stayed the same.

## Doubts
Read: every use of `add_static`, `web.static` and `follow_symlinks` in the Python files at this
commit; there is one call. The default was read in aiohttp's own code at tag v3.8.4. Not read:
the code of its dependencies. The `add_static` call was added to `repo.json` by hand: our twin's
parser does not follow `app.router`.

## Lines
- `setup.cfg:40` sha256 153e5d19f4cc26beff4ff7181e51806bb5bf9c1f0ef42e9a7ab14fd036445fac ([open](https://github.com/aleph-im/pyaleph/blob/38f8fa7361e6d697e3843a1800cb1c942a9656f7/setup.cfg#L40))
- `src/aleph/web/controllers/routes.py:22` sha256 118088537328cae94340a27fe7d89ad3cbabb58a074ca1659eba89f9fff25799 ([open](https://github.com/aleph-im/pyaleph/blob/38f8fa7361e6d697e3843a1800cb1c942a9656f7/src/aleph/web/controllers/routes.py#L22))
- `src/aleph/web/controllers/routes.py:24` sha256 45c7e8c3aa512fb8de608c6df0b9121abd5d767fee0cc0de1458df5bbb1a4ba0 ([open](https://github.com/aleph-im/pyaleph/blob/38f8fa7361e6d697e3843a1800cb1c942a9656f7/src/aleph/web/controllers/routes.py#L24))
