# gitpython-clone-nautobot-not-affected

- Advisory: https://osv.dev/vulnerability/GHSA-hcpj-qp55-gfph
- Repo: https://github.com/nautobot/nautobot at commit `5e7fcd258041a05b83f23654217c1ce561a5a3a0`
- Status: see `approved.json`; not listed there means waiting for Rudra's review
- KEV: CVE-2022-24439 not listed (checked 2026-12-25, https://github.com/cisagov/kev-data/blob/2907ab2297f5f3350e92cc0e1359bcc703371a57/known_exploited_vulnerabilities.json)

## Why
Not affected, although the version is in range and a user's address reaches the vulnerable function.
The attack needs an address of a special kind, such as `ext::`, which tells git to run a command.
Nautobot accepts `http` and `https` addresses only, and refuses others before it saves them.

## Real fix
None needed for this advisory. The maintainers still moved to 3.1.30 in v1.5.8 because of this flaw.

## Doubts
The maintainers' upgrade does not mean that Nautobot was open to attack; it is the safe thing to do.
The check runs in the forms and the web interface for programs. Code that writes to the database
directly skips it, but whoever can do that already has control. The token that is put into the
address is escaped first.

## Lines
- `poetry.lock:975` sha256 098e57f9acd7ab8b077aa30e1392b0c15880e2677b70d2c58d3351e942a36388 ([open](https://github.com/nautobot/nautobot/blob/5e7fcd258041a05b83f23654217c1ce561a5a3a0/poetry.lock#L975))
- `nautobot/utilities/git.py:65` sha256 8521ac7b8d586f9d1c1f16dc1eda73143d9a128423d14d3ab88caceb495c6bde ([open](https://github.com/nautobot/nautobot/blob/5e7fcd258041a05b83f23654217c1ce561a5a3a0/nautobot/utilities/git.py#L65))
- `nautobot/extras/models/datasources.py:39` sha256 22c9cc0c23dc0ffbf4755c8fb04156dba684239e9c171624eae46d3915e3e477 ([open](https://github.com/nautobot/nautobot/blob/5e7fcd258041a05b83f23654217c1ce561a5a3a0/nautobot/extras/models/datasources.py#L39))
- `nautobot/extras/datasources/git.py:218` sha256 a1ae26c92a16257b3a013966fba16820951856cf9884f1316b7e04d23623be33 ([open](https://github.com/nautobot/nautobot/blob/5e7fcd258041a05b83f23654217c1ce561a5a3a0/nautobot/extras/datasources/git.py#L218))
- `nautobot/extras/datasources/git.py:252` sha256 c9efa436188e3a173b9af35b77e6e375dfc2fc12376473d368e23bbd587ee7ff ([open](https://github.com/nautobot/nautobot/blob/5e7fcd258041a05b83f23654217c1ce561a5a3a0/nautobot/extras/datasources/git.py#L252))
