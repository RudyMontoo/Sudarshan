# lxml-cleaner-searx-not-affected

- Advisory: https://osv.dev/vulnerability/GHSA-55x5-fj6c-h6m8
- Repo: https://github.com/searx/searx at commit `ae122ea943f77600fd97556503c483dcd92e1e63`
- Status: see `approved.json`; not listed there means waiting for Rudra's review
- KEV: CVE-2021-43818 not listed (checked 2026-12-24, https://github.com/cisagov/kev-data/blob/2907ab2297f5f3350e92cc0e1359bcc703371a57/known_exploited_vulnerabilities.json)

## Why
Not affected, although the version is in range and searx reads HTML from strangers all day.
The flaw is only in lxml's HTML cleaner, `lxml.html.clean`. searx never imports it: every lxml
import in the repo is `etree` or `html`, used to parse pages and pick out text. Importing
`lxml.html` does not load the cleaner, and no call here asks for it.

## Real fix
None needed for this advisory.

## Doubts
Read: every import of lxml in the Python files at this commit, and a search of all files for
the cleaner's names, with no hit. Not read: the code of its dependencies. "No use found" is
the evidence, so there is no single line that proves it; the cited lines show what is used.

## Lines
- `requirements.txt:7` sha256 ae0a15f41375e69792de2cb231a2e0bf86ce66e60fff50d80c54f2226fed9e37 ([open](https://github.com/searx/searx/blob/ae122ea943f77600fd97556503c483dcd92e1e63/requirements.txt#L7))
- `searx/utils.py:12` sha256 9c06a54b3e85d635525e79853819664ff568ab314b29e5b1865615aa8fa4eacd ([open](https://github.com/searx/searx/blob/ae122ea943f77600fd97556503c483dcd92e1e63/searx/utils.py#L12))
- `searx/utils.py:152` sha256 5e61be755ef2072d24eff303a8e9ef892f8ef7e1ff1273b41cc4efab87e76130 ([open](https://github.com/searx/searx/blob/ae122ea943f77600fd97556503c483dcd92e1e63/searx/utils.py#L152))
- `searx/utils.py:13` sha256 f0ae51a52d77d1db4141ae7d3380391322120389009e421f2500c29f24a92225 ([open](https://github.com/searx/searx/blob/ae122ea943f77600fd97556503c483dcd92e1e63/searx/utils.py#L13))
