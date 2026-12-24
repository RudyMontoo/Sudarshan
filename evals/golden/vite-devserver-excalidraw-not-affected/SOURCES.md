# vite-devserver-excalidraw-not-affected

- Advisory: https://osv.dev/vulnerability/GHSA-p4f5-76q4-ffq7
- Repo: https://github.com/excalidraw/excalidraw at commit `c2afe49b0c37eef1983e65fc6a4a15d873a1fd0c`
- Status: see `approved.json`; not listed there means waiting for Rudra's review
- KEV: CVE-2026-140097 listed 2026-12-11 (checked 2026-12-25, https://github.com/cisagov/kev-data/blob/2907ab2297f5f3350e92cc0e1359bcc703371a57/known_exploited_vulnerabilities.json)

## Why
Not affected, although the version is in range. The flaw needs a development server that is opened to
the network. Excalidraw sets a port but no `host`, and starts `vite` without `--host`, so only the
developer's own computer can reach it. Visitors get built files from nginx. Same advisory as
`vite-devserver-torino-parking-affected`, with the opposite answer.

## Real fix
None needed for this advisory.

## Doubts
A developer can still type `--host` by hand. Read: all Vite settings files, the scripts in every
`package.json`, the Dockerfile and docker-compose.yml.

## Lines
- `pnpm-lock.yaml:6417` sha256 700ee6c3eb7c613ed4500a143db4c9a958f1985130b299d4b51ad30325d3228a ([open](https://github.com/excalidraw/excalidraw/blob/c2afe49b0c37eef1983e65fc6a4a15d873a1fd0c/pnpm-lock.yaml#L6417))
- `excalidraw-app/vite.config.mts:156` sha256 c7fd8009ea66c7f1cc9d9140ac7ba1990711f916466a29594ed7c32bbc784a50 ([open](https://github.com/excalidraw/excalidraw/blob/c2afe49b0c37eef1983e65fc6a4a15d873a1fd0c/excalidraw-app/vite.config.mts#L156))
- `excalidraw-app/vite.config.mts:157` sha256 ca8b691dd9960dc52ebca5013af9b9d24569bd15c44393a649fb7cd9cc0325a7 ([open](https://github.com/excalidraw/excalidraw/blob/c2afe49b0c37eef1983e65fc6a4a15d873a1fd0c/excalidraw-app/vite.config.mts#L157))
- `excalidraw-app/package.json:57` sha256 1255f12f64058eeaa56f0ab1e3a43c0e38a0bcf9cb4d2bd1a9dc75dabb83b138 ([open](https://github.com/excalidraw/excalidraw/blob/c2afe49b0c37eef1983e65fc6a4a15d873a1fd0c/excalidraw-app/package.json#L57))
- `Dockerfile:26` sha256 bc5bbba73dd00f3b8f4ba04af8e9c3a01bf1621b13f05167c648cac558338fc8 ([open](https://github.com/excalidraw/excalidraw/blob/c2afe49b0c37eef1983e65fc6a4a15d873a1fd0c/Dockerfile#L26))
