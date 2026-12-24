# tqdm-cli-ot-sca-not-affected

- Advisory: https://osv.dev/vulnerability/GHSA-g7vv-2v7x-gj9p
- Repo: https://github.com/lowRISC/ot-sca at commit `0383f5e24d7d0fff34be49ea029ec0f3308a0d4f`
- Status: see `approved.json`; not listed there means waiting for Rudra's review
- KEV: CVE-2024-34062 not listed (checked 2026-12-25, https://github.com/cisagov/kev-data/blob/2907ab2297f5f3350e92cc0e1359bcc703371a57/known_exploited_vulnerabilities.json)

## Why
Not affected, although the version is in range and tqdm is used in many files. The flaw is only in
tqdm's own command line, which runs the text of some options as code. This repo never starts that
command. It uses `tqdm(...)` in Python to draw progress bars.

## Real fix
None needed for this advisory.

## Doubts
Read: every line that names tqdm, in all files, notebooks and scripts included. Not checked: whether
a person types the command by hand; they could then only attack themselves.

## Lines
- `python-requirements.txt:23` sha256 654818126279a3e44ab4d4e7fd59acf0fa6eeee101a2a1850360e5dd08c28d41 ([open](https://github.com/lowRISC/ot-sca/blob/0383f5e24d7d0fff34be49ea029ec0f3308a0d4f/python-requirements.txt#L23))
- `capture/capture_aes.py:349` sha256 93e9a425a962131c2f753f2af50e34f4d46794cae2e936818591e20246469769 ([open](https://github.com/lowRISC/ot-sca/blob/0383f5e24d7d0fff34be49ea029ec0f3308a0d4f/capture/capture_aes.py#L349))
- `util/cw_to_trs.py:126` sha256 d53036880563222abf529c3f44b398b290573337d131ac7b8e0558ae821efe45 ([open](https://github.com/lowRISC/ot-sca/blob/0383f5e24d7d0fff34be49ea029ec0f3308a0d4f/util/cw_to_trs.py#L126))
