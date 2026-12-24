# aiohttp-symlink-kubeonoff-affected

- Advisory: https://osv.dev/vulnerability/GHSA-5h86-8mv2-jq9f
- Repo: https://github.com/GambitResearch/kubeonoff at commit `ffaee305931b0c1c1ee15b0c5b9cf39a3b2884fd`
- Status: see `approved.json`; not listed there means waiting for Rudra's review
- KEV: CVE-2024-23334 not listed (checked 2026-12-24, https://github.com/cisagov/kev-data/blob/2907ab2297f5f3350e92cc0e1359bcc703371a57/known_exploited_vulnerabilities.json)

## Why
Affected. With `follow_symlinks=True`, aiohttp before 3.9.2 does not check that a requested file
is inside the served folder, so `..` in the address reads any file. kubeonoff pins 3.1.3 and serves
its web page with that option. The same container holds the Kubernetes token that the app reads
at start, so a visitor can read that token and use it without the app's own limits.

## Real fix
The repo has not changed since 2020; no fix was made.

## Doubts
The README says to put a login proxy in front, so the attacker is a user who may open the page.
The same README promises that such a user cannot do more than the page allows, and this breaks it.
A proxy that cleans up `..` could stop the attack. Upgrading from 3.1.3 is a big step; removing
the option is enough for this flaw. The `add_static` call was added to `repo.json` by hand: our
twin's parser does not follow `app.router`.

## Lines
- `requirements.txt:2` sha256 0c5c53d1e0e572cb2b9890bec2f25b9ed0b5e59f756edecaa93494e8057622d6 ([open](https://github.com/GambitResearch/kubeonoff/blob/ffaee305931b0c1c1ee15b0c5b9cf39a3b2884fd/requirements.txt#L2))
- `kubeonoff/main.py:504` sha256 118088537328cae94340a27fe7d89ad3cbabb58a074ca1659eba89f9fff25799 ([open](https://github.com/GambitResearch/kubeonoff/blob/ffaee305931b0c1c1ee15b0c5b9cf39a3b2884fd/kubeonoff/main.py#L504))
- `kubeonoff/main.py:508` sha256 b7079a83bf202017d23c902b3595ac8ccf98461b6527db652aae6a61aeb1429a ([open](https://github.com/GambitResearch/kubeonoff/blob/ffaee305931b0c1c1ee15b0c5b9cf39a3b2884fd/kubeonoff/main.py#L508))
- `kubeonoff/main.py:532` sha256 03aeb77562c7b5626d125bdd6fb212c44f196f52a695d30f53b4475ab63fd9be ([open](https://github.com/GambitResearch/kubeonoff/blob/ffaee305931b0c1c1ee15b0c5b9cf39a3b2884fd/kubeonoff/main.py#L532))
- `kubeonoff/main.py:481` sha256 3ef8989173170c9978a1abda3cc7f3e63ea2329979482de2767be7cf7238848d ([open](https://github.com/GambitResearch/kubeonoff/blob/ffaee305931b0c1c1ee15b0c5b9cf39a3b2884fd/kubeonoff/main.py#L481))
