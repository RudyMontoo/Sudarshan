# black-redos-forwarder-not-affected

- Advisory: https://osv.dev/vulnerability/GHSA-fj7x-q9j7-g6q6
- Repo: https://github.com/ess-dmsc/forwarder at commit `432a406627ae87496ccefbf897c419b1c0b3c54f`
- Status: see `approved.json`; not listed there means waiting for Rudra's review
- KEV: CVE-2024-21503 not listed (checked 2026-12-24, https://github.com/cisagov/kev-data/blob/2907ab2297f5f3350e92cc0e1359bcc703371a57/known_exploited_vulnerabilities.json)

## Why
Not affected, although the version is in range. Black is slow on a crafted source file, so it matters
for a service that formats strangers' code. Here Black is a development tool: it is only in the `dev`
extra, the program never imports it, and it runs on the repo's own code.

## Real fix
None needed for this advisory.

## Doubts
The build server also runs Black on proposed changes, so a contributor could make their own check
hang. That stops a build job, not the program. Unlike a malicious package, a flaw in a tool needs
input from an attacker; compare `event-stream-malware-copay-affected`, where `dev` does not help.

## Lines
- `requirements-dev.txt:7` sha256 9c28f33944b184f7b9a592b284d23aa58958a094a2b8ca9e46aa0a84e1bcd621 ([open](https://github.com/ess-dmsc/forwarder/blob/432a406627ae87496ccefbf897c419b1c0b3c54f/requirements-dev.txt#L7))
- `pyproject.toml:28` sha256 1b921ec83fffbf10baae81167f6ebe17fa276bde0a4b5be2c0d8d4333952e094 ([open](https://github.com/ess-dmsc/forwarder/blob/432a406627ae87496ccefbf897c419b1c0b3c54f/pyproject.toml#L28))
- `Jenkinsfile:47` sha256 d97872849babf960190f2c811f24eb78849d55e2e61c1d28805829d4d2b30494 ([open](https://github.com/ess-dmsc/forwarder/blob/432a406627ae87496ccefbf897c419b1c0b3c54f/Jenkinsfile#L47))
- `.pre-commit-config.yaml:6` sha256 31d3055bb1cc0c8a07e09503900b264692da965e6a4df1a90a16867452d536ca ([open](https://github.com/ess-dmsc/forwarder/blob/432a406627ae87496ccefbf897c419b1c0b3c54f/.pre-commit-config.yaml#L6))
