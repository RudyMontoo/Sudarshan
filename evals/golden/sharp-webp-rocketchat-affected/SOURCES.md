# sharp-webp-rocketchat-affected

- Advisory: https://osv.dev/vulnerability/GHSA-54xq-cgqr-rpm3
- Repo: https://github.com/RocketChat/Rocket.Chat at commit `a4ad199f13ebdb102067463e38632fbcab02fb9b`
- Status: see `approved.json`; not listed there means waiting for Rudra's review
- KEV: CVE-2023-4863 listed 2023-09-13 (checked 2026-12-24, https://github.com/cisagov/kev-data/blob/2907ab2297f5f3350e92cc0e1359bcc703371a57/known_exploited_vulnerabilities.json) via GHSA-j7hp-h8jx-5ppr, which the advisory names

## Why
Affected. The advisory is about the WebP decoder bundled with sharp before 0.32.6, and the
lock holds 0.22.1. When a user posts a file whose type starts with `image/`,
`sendFileMessage` calls `resizeImagePreview` with no other condition. That function streams
the file into sharp, which shrinks it and writes a JPEG, so the whole picture is decoded.
File upload is on by default, and the default type lists block only SVG.

## Real fix
The maintainers moved to sharp 0.32.6 in release 6.5.0 (`apps/meteor/package.json`); 6.4.2 still had 0.30.7.

## Doubts
An administrator can switch uploads off or block `image/webp`; the answer is for the defaults in
the code. The nearby `metadata()` calls only read the header and are not the evidence. The
advisory has no CVE of its own; it names the libwebp advisory, whose CVE is checked above.
`repo.json` is what our twin's parser finds; it misses one more call, in
`server/services/image/service.ts`.

## Lines
- `package-lock.json:32809` sha256 811a6217579904a00036aa8bd0b08f2aa2da991650eb277ec96f928167bab9bd ([open](https://github.com/RocketChat/Rocket.Chat/blob/a4ad199f13ebdb102067463e38632fbcab02fb9b/package-lock.json#L32809))
- `app/file-upload/server/lib/FileUpload.js:263` sha256 e2bf2d21d2ce2e6f9fccd5799841a29aa01d385da871d496f8401ed3d69e989a ([open](https://github.com/RocketChat/Rocket.Chat/blob/a4ad199f13ebdb102067463e38632fbcab02fb9b/app/file-upload/server/lib/FileUpload.js#L263))
- `app/file-upload/server/methods/sendFileMessage.ts:66` sha256 21d77b48eb55de2c0fa1500ab7aba8809adfd15a8f4c21524099b263eef9ffe8 ([open](https://github.com/RocketChat/Rocket.Chat/blob/a4ad199f13ebdb102067463e38632fbcab02fb9b/app/file-upload/server/methods/sendFileMessage.ts#L66))
- `app/file-upload/server/lib/FileUpload.js:268` sha256 50f567aed1033c70085912b346c0b7d585c730f21268b742b8142fefb2370487 ([open](https://github.com/RocketChat/Rocket.Chat/blob/a4ad199f13ebdb102067463e38632fbcab02fb9b/app/file-upload/server/lib/FileUpload.js#L268))
- `app/file-upload/server/startup/settings.ts:4` sha256 598c360091e9ebf9cd01f470bc320a54cdbc2c6eea47c418b5906e7f82976213 ([open](https://github.com/RocketChat/Rocket.Chat/blob/a4ad199f13ebdb102067463e38632fbcab02fb9b/app/file-upload/server/startup/settings.ts#L4))
- `app/file-upload/server/startup/settings.ts:15` sha256 9e53068508727e4f74c461c618fd24c63983a29d7db719cf03245e9a354688a8 ([open](https://github.com/RocketChat/Rocket.Chat/blob/a4ad199f13ebdb102067463e38632fbcab02fb9b/app/file-upload/server/startup/settings.ts#L15))
- `app/file-upload/server/startup/settings.ts:21` sha256 119b62345acf86f1499b4356b7e0d5eb06db56a21639094cd7fd1bcbedc9fc75 ([open](https://github.com/RocketChat/Rocket.Chat/blob/a4ad199f13ebdb102067463e38632fbcab02fb9b/app/file-upload/server/startup/settings.ts#L21))
