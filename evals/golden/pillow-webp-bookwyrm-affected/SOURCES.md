# pillow-webp-bookwyrm-affected

- Advisory: https://osv.dev/vulnerability/GHSA-j7hp-h8jx-5ppr
- Repo: https://github.com/bookwyrm-social/bookwyrm at commit `1093e95de77e1ea59c44566c75536d7af4ac518b`
- Status: see `approved.json`; not listed there means waiting for Rudra's review
- KEV: CVE-2023-4863 listed 2023-09-13 (checked 2026-12-24, https://github.com/cisagov/kev-data/blob/2907ab2297f5f3350e92cc0e1359bcc703371a57/known_exploited_vulnerabilities.json)
- KEV: CVE-2023-5129 not listed (checked 2026-12-24, https://github.com/cisagov/kev-data/blob/2907ab2297f5f3350e92cc0e1359bcc703371a57/known_exploited_vulnerabilities.json)

## Why
Affected. The advisory is about the WebP decoder that Pillow bundles, up to 10.0.0. BookWyrm
pins 9.4.0 and installs it with pip, so it gets the bundled copy. A logged-in user's uploaded
avatar goes straight to `Image.open`, and the next step resizes it, which decodes it.
Nothing limits the format, so a WebP file reaches the decoder.

## Real fix
The maintainers moved to Pillow 10.0.1 by release v0.7.0 (`requirements.txt` at that tag).

## Doubts
The upload form checks that the file is an image. That check also uses Pillow, so it does not protect.

## Lines
- `requirements.txt:18` sha256 93296ecd0392f315bc186b28b70eabbc1588789d9dfc7918e69a64ddc27b7039 ([open](https://github.com/bookwyrm-social/bookwyrm/blob/1093e95de77e1ea59c44566c75536d7af4ac518b/requirements.txt#L18))
- `bookwyrm/views/preferences/edit_user.py:48` sha256 f91f2873f4e7ad6b3987b205c573175fdf03d622c2279d82b91107f853928b4c ([open](https://github.com/bookwyrm-social/bookwyrm/blob/1093e95de77e1ea59c44566c75536d7af4ac518b/bookwyrm/views/preferences/edit_user.py#L48))
