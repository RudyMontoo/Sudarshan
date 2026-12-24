# sqlparse-redos-redash-affected

- Advisory: https://osv.dev/vulnerability/GHSA-rrm6-wvj7-cwh2
- Repo: https://github.com/getredash/redash at commit `2589bef1f21b7c84e4ceacdf5cd2c620bdedb111`
- Status: see `approved.json`; not listed there means waiting for Rudra's review
- KEV: CVE-2023-30608 not listed (checked 2026-12-24, https://github.com/cisagov/kev-data/blob/2907ab2297f5f3350e92cc0e1359bcc703371a57/known_exploited_vulnerabilities.json)

## Why
Affected. The flaw is a slow pattern in the part of sqlparse that splits SQL into words, so
every parse or format call runs it. Redash pins 0.3.0. Its `/api/queries/format` address
takes the text a logged-in user sends and gives it straight to `sqlparse.format`, with no
limit on length or content.

## Real fix
The maintainers had moved to sqlparse 0.5.0 by release v25.1.0 (`pyproject.toml` at that tag).

## Doubts
The sender must be logged in. The advisory does not name the pattern; the fixing commit does,
and the same pattern is in `sqlparse/keywords.py` at tag 0.3.0 and gone at 0.4.4. A server
time limit may stop a stuck request; that depends on the installation.

## Lines
- `requirements.txt:32` sha256 d3fca2a04c7b54490974c68e01cce935686a10392f4d81e484d487df585e5306 ([open](https://github.com/getredash/redash/blob/2589bef1f21b7c84e4ceacdf5cd2c620bdedb111/requirements.txt#L32))
- `redash/handlers/queries.py:65` sha256 48edbc4bf971cb577eb60b34e3ebde8b95c4a5b0e310244717c113763310b97d ([open](https://github.com/getredash/redash/blob/2589bef1f21b7c84e4ceacdf5cd2c620bdedb111/redash/handlers/queries.py#L65))
- `redash/handlers/queries.py:68` sha256 733fd66d6491302539fab8a87edbf08af2344c706c077a91418588671125be2a ([open](https://github.com/getredash/redash/blob/2589bef1f21b7c84e4ceacdf5cd2c620bdedb111/redash/handlers/queries.py#L68))
- `redash/handlers/queries.py:55` sha256 add1f97ae71999e23e74ec1a60d7344642c1edbb998e71001999e80bcafa5165 ([open](https://github.com/getredash/redash/blob/2589bef1f21b7c84e4ceacdf5cd2c620bdedb111/redash/handlers/queries.py#L55))
