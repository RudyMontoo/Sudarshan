# cookie-fields-uptime-kuma-not-affected

- Advisory: https://osv.dev/vulnerability/GHSA-pxg6-pf52-xh8x
- Repo: https://github.com/louislam/uptime-kuma at commit `2778929f7457b76d2e72f09f1dd3d28a0c157698`
- Status: see `approved.json`; not listed there means waiting for Rudra's review
- KEV: CVE-2024-47764 not listed (checked 2026-12-25, https://github.com/cisagov/kev-data/blob/2907ab2297f5f3350e92cc0e1359bcc703371a57/known_exploited_vulnerabilities.json)

## Why
Not affected. Express and socket.io bring in two old copies of `cookie`. The flaw needs an attacker who
picks the *name*, path or domain of a cookie that the server sets. Uptime Kuma's server sets no cookie at
all: nothing calls `res.cookie` or `res.clearCookie`, and socket.io is started without its `cookie` option.

## Real fix
None needed for this advisory. Release 1.23.16 has 0.7.1 in the place of 0.6.0, through a newer express.

## Doubts
Read: every line in `server/` and `extra/` that names a cookie or sets a header. None of
them sets a cookie. A proxy in front may set cookies, but not with this package.

## Lines
- `package-lock.json:8318` sha256 3a0545c3c00540f506d288033515ad1057ddf085ed78fd238a1f6f4ca440ef33 ([open](https://github.com/louislam/uptime-kuma/blob/2778929f7457b76d2e72f09f1dd3d28a0c157698/package-lock.json#L8318))
- `package-lock.json:9332` sha256 07b41b22e44153bf0d8dc87f3a9a1b312357574ec4b1124a0ddd3bb5073b4441 ([open](https://github.com/louislam/uptime-kuma/blob/2778929f7457b76d2e72f09f1dd3d28a0c157698/package-lock.json#L9332))
- `package-lock.json:9383` sha256 e4f12fb53ea606de700128f8038a9addb2c9a6eca02ea0eca0cc5ac9fab3c499 ([open](https://github.com/louislam/uptime-kuma/blob/2778929f7457b76d2e72f09f1dd3d28a0c157698/package-lock.json#L9383))
- `package-lock.json:10129` sha256 795e702fa0751ddaccd1997123d9ab614e53681c36a23fdc46f864363db9b339 ([open](https://github.com/louislam/uptime-kuma/blob/2778929f7457b76d2e72f09f1dd3d28a0c157698/package-lock.json#L10129))
- `package.json:100` sha256 f7816a8d58b687f46e719f72b35435e757108f91b15eabbe4a1c5e26303adc9f ([open](https://github.com/louislam/uptime-kuma/blob/2778929f7457b76d2e72f09f1dd3d28a0c157698/package.json#L100))
- `package.json:141` sha256 b49c7903084e08b505126fee1ca0ab2698232f6bfd5d60d67318a57e546aa48b ([open](https://github.com/louislam/uptime-kuma/blob/2778929f7457b76d2e72f09f1dd3d28a0c157698/package.json#L141))
- `server/uptime-kuma-server.js:75` sha256 7469f531f57128013cd33537bc3c2b0445544fb658ddb1fbd2969652e33813c5 ([open](https://github.com/louislam/uptime-kuma/blob/2778929f7457b76d2e72f09f1dd3d28a0c157698/server/uptime-kuma-server.js#L75))
- `server/uptime-kuma-server.js:110` sha256 38b2d0e58376f883151efce95a28a03c51ea8af6d0badc7ae4ee727112fcd303 ([open](https://github.com/louislam/uptime-kuma/blob/2778929f7457b76d2e72f09f1dd3d28a0c157698/server/uptime-kuma-server.js#L110))
