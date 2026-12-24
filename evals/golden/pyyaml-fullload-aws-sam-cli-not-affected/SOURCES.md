# pyyaml-fullload-aws-sam-cli-not-affected

- Advisory: https://osv.dev/vulnerability/GHSA-8q59-q68h-6hv4
- Repo: https://github.com/aws/aws-sam-cli at commit `aa21a2dda8239019b86465911911eb88ea21b617`
- Status: see `approved.json`; not listed there means waiting for Rudra's review
- KEV: CVE-2020-14343 not listed (checked 2026-12-24, https://github.com/cisagov/kev-data/blob/2907ab2297f5f3350e92cc0e1359bcc703371a57/known_exploited_vulnerabilities.json)

## Why
Not affected, although the version is in range and the tool reads templates written by
others. The flaw needs `full_load` or `FullLoader`. Every YAML read in `samcli/` goes through
`yaml_parse` in `samcli/yamlhelper.py`, which calls `safe_load`. The two constructors it adds
go on `SafeLoader` and only build dictionaries and template functions.

## Real fix
None needed for this advisory.

## Doubts
Read: every use of `yaml` under `samcli/` at this commit. Not read: the code of its dependencies.

## Lines
- `requirements/reproducible-linux.txt:155` sha256 db53c8e45aea2041d7d32d5222aa4881d4c805a85a779e2169189112a154f2df ([open](https://github.com/aws/aws-sam-cli/blob/aa21a2dda8239019b86465911911eb88ea21b617/requirements/reproducible-linux.txt#L155))
- `samcli/yamlhelper.py:94` sha256 9ad1e4237b816f0fb363dc85a90e2e244ed32165a7db911116161612670c56f9 ([open](https://github.com/aws/aws-sam-cli/blob/aa21a2dda8239019b86465911911eb88ea21b617/samcli/yamlhelper.py#L94))
- `samcli/yamlhelper.py:92` sha256 59df42e85d2bc16c895fbe95b38283a3c74241dbe45a7291f4203c3ee485d855 ([open](https://github.com/aws/aws-sam-cli/blob/aa21a2dda8239019b86465911911eb88ea21b617/samcli/yamlhelper.py#L92))
- `samcli/yamlhelper.py:93` sha256 aa02b53e8ad556cca99929a23bcf005e9ba7008839ac214cc2d6e337d97ecef0 ([open](https://github.com/aws/aws-sam-cli/blob/aa21a2dda8239019b86465911911eb88ea21b617/samcli/yamlhelper.py#L93))
