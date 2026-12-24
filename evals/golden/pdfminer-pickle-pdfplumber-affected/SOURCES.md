# pdfminer-pickle-pdfplumber-affected

- Advisory: https://osv.dev/vulnerability/GHSA-wf5f-4jwr-ppcp
- Repo: https://github.com/jsvine/pdfplumber at commit `c6a24be50d6e405e22f84b75e980737541e33732`
- Status: see `approved.json`; not listed there means waiting for Rudra's review
- KEV: CVE-2025-64512 not listed (checked 2026-12-25, https://github.com/cisagov/kev-data/blob/2907ab2297f5f3350e92cc0e1359bcc703371a57/known_exploited_vulnerabilities.json)

## Why
Affected. pdfplumber reads text and tables out of PDF files, and pdfminer.six does the reading. It gives
every page of the caller's PDF to pdfminer. In this version a crafted PDF can name a file on the machine
that pdfminer then loads as Python data, which runs code. `requirements.txt` pins the version with `==`,
and `setup.py` uses that file, so everyone who installs pdfplumber gets the flawed one.

## Real fix
Release v0.11.8 pins 20251107, the first fixed version.

## Doubts
The attacker also needs a second file, ending in `.pickle.gz`. On Windows the PDF can point to one on the
attacker's own server; on Linux and macOS it must already be on the machine, at a known place, which is
much harder. So the danger depends on the program that uses pdfplumber.
A later flaw in the same code (GHSA-f83h-ghpp-7wcc) needs 20251230; that is another event.

## Lines
- `requirements.txt:1` sha256 1e20de12ff46baa042ef80affd1c1424509916ca81a94c2d1d0a9ad754787500 ([open](https://github.com/jsvine/pdfplumber/blob/c6a24be50d6e405e22f84b75e980737541e33732/requirements.txt#L1))
- `setup.py:19` sha256 00a2e7c9ee159fca80128e6647a27296b7ab68d7f0c32be2ad8dfcfa1a60683c ([open](https://github.com/jsvine/pdfplumber/blob/c6a24be50d6e405e22f84b75e980737541e33732/setup.py#L19))
- `pdfplumber/pdf.py:50` sha256 f2d6052857287b0e8061c78e6623fee0d5dfb407240f1c5b314dcdccab8ab165 ([open](https://github.com/jsvine/pdfplumber/blob/c6a24be50d6e405e22f84b75e980737541e33732/pdfplumber/pdf.py#L50))
- `pdfplumber/page.py:264` sha256 c81c0ee5e99941ae7ef2c41f37311897d0cb89bd8efb6e764423687aa38ef318 ([open](https://github.com/jsvine/pdfplumber/blob/c6a24be50d6e405e22f84b75e980737541e33732/pdfplumber/page.py#L264))
- `pdfplumber/page.py:266` sha256 2f87a175b5f8fb59f02f2cf8d6045552d1e762849d8c7842ba618f50408ca35d ([open](https://github.com/jsvine/pdfplumber/blob/c6a24be50d6e405e22f84b75e980737541e33732/pdfplumber/page.py#L266))
