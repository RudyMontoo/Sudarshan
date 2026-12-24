# gradio-file-sd-webui-affected

- Advisory: https://osv.dev/vulnerability/GHSA-6qm2-wpxq-7qh2
- Repo: https://github.com/AUTOMATIC1111/stable-diffusion-webui at commit `82a973c04367123ae98bd9abdf80d9eda9b910e2`
- Status: see `approved.json`; not listed there means waiting for Rudra's review
- KEV: CVE-2023-51449 not listed (checked 2026-12-25, https://github.com/cisagov/kev-data/blob/2907ab2297f5f3350e92cc0e1359bcc703371a57/known_exploited_vulnerabilities.json)

## Why
Affected. Gradio's `/file` address should give out only files of the app. Before 4.11.0 the check
looks for `..` at the start of the path only, so `folder/../../secret` gets through. The web UI pins
3.41.2 and starts its whole page with Gradio, so the address is always there.

## Real fix
No fix: v1.10.1 was still the newest release on 2026-12-25, and the `dev` branch pins the same version.

## Doubts
By default only the own computer can reach it. `--listen` and `--share` open it to others, and the
advisory is about those. The jump from 3.41.2 to 4.x breaks the interface, which is probably why it
never happened. The check was read in Gradio's code at 3.41.2, 4.10.0 and 4.11.0. The `launch` call
was added to `repo.json` by hand: the twin does not follow `shared.demo`.

## Lines
- `requirements_versions.txt:11` sha256 7780ff548dd895201d78c8eebb8286429a980d9ca4aedffe350dc5a836311009 ([open](https://github.com/AUTOMATIC1111/stable-diffusion-webui/blob/82a973c04367123ae98bd9abdf80d9eda9b910e2/requirements_versions.txt#L11))
- `webui.py:79` sha256 2d41c26acce32c41d67f766b9364342572e7f569fa3f26e2fcc9045f72b63033 ([open](https://github.com/AUTOMATIC1111/stable-diffusion-webui/blob/82a973c04367123ae98bd9abdf80d9eda9b910e2/webui.py#L79))
- `modules/cmd_args.py:77` sha256 650faa8792eb1b954a9c5291ba923a06992ec33c009e96d8186adbe2676c4a8d ([open](https://github.com/AUTOMATIC1111/stable-diffusion-webui/blob/82a973c04367123ae98bd9abdf80d9eda9b910e2/modules/cmd_args.py#L77))
- `modules/cmd_args.py:47` sha256 c3f90e6acb37cc4ba6e58fc8218be5b407ab736516c23df8fb62ea7651e7e5ea ([open](https://github.com/AUTOMATIC1111/stable-diffusion-webui/blob/82a973c04367123ae98bd9abdf80d9eda9b910e2/modules/cmd_args.py#L47))
