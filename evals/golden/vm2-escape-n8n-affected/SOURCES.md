# vm2-escape-n8n-affected

- Advisory: https://osv.dev/vulnerability/GHSA-7jxr-cg7f-gpgv
- Repo: https://github.com/n8n-io/n8n at commit `5dd92c6b9490b02243ab2eeedee4b06006555460`
- Status: see `approved.json`; not listed there means waiting for Rudra's review
- KEV: CVE-2023-29017 not listed (checked 2026-12-24, https://github.com/cisagov/kev-data/blob/2907ab2297f5f3350e92cc0e1359bcc703371a57/known_exploited_vulnerabilities.json)

## Why
Affected. The flaw lets code inside the vm2 sandbox break out and run commands on the server.
n8n's Function and Code steps exist to run code that a user types into a workflow, and both
run it in vm2's `NodeVM`, as an async function, which is the kind the advisory describes. The
lock holds 3.9.11.

## Real fix
The maintainers moved to vm2 3.9.15 in release 0.224.0; 0.223.0 still had 3.9.11.

## Doubts
The attacker needs an account that can edit workflows. n8n supports several users, and the
sandbox is the only thing between their code and the server, so the flaw matters there. On an
installation with one trusted user the risk is small. vm2 has had many later escapes, so
3.9.15 fixes this advisory only. The Code step extends `NodeVM`
(`Sandbox.ts:16`); our twin's parser records calls only, so `repo.json` does not show it.

## Lines
- `pnpm-lock.yaml:21107` sha256 c813510f831a3e78e8bb46838162e5b2b56dacc5cceff5279cbc9e107687307b ([open](https://github.com/n8n-io/n8n/blob/5dd92c6b9490b02243ab2eeedee4b06006555460/pnpm-lock.yaml#L21107))
- `packages/nodes-base/nodes/Function/Function.node.ts:170` sha256 0ba84a5cde5e6c49082cc17926ce8322ee20fdae3ce08109fd3fb8656b09d657 ([open](https://github.com/n8n-io/n8n/blob/5dd92c6b9490b02243ab2eeedee4b06006555460/packages/nodes-base/nodes/Function/Function.node.ts#L170))
- `packages/nodes-base/nodes/Function/Function.node.ts:181` sha256 87628a5a407d1790e9415944e45d32d1f4355d350b795ab8cb17487d3adca8e0 ([open](https://github.com/n8n-io/n8n/blob/5dd92c6b9490b02243ab2eeedee4b06006555460/packages/nodes-base/nodes/Function/Function.node.ts#L181))
- `packages/nodes-base/nodes/Code/Sandbox.ts:16` sha256 7fc38156f11deba893d47e43ef9fad20c1c370fc9004406af9a58b13ea4b7784 ([open](https://github.com/n8n-io/n8n/blob/5dd92c6b9490b02243ab2eeedee4b06006555460/packages/nodes-base/nodes/Code/Sandbox.ts#L16))
- `packages/nodes-base/nodes/Code/Sandbox.ts:60` sha256 23160c11d07b39f68e690957ac896f42bdf7e7b52d559245377b103cb6ae3c87 ([open](https://github.com/n8n-io/n8n/blob/5dd92c6b9490b02243ab2eeedee4b06006555460/packages/nodes-base/nodes/Code/Sandbox.ts#L60))
- `packages/nodes-base/nodes/Code/Code.node.ts:90` sha256 32eefecdad4d0b2cdd636ba250f83d3d8048138a878dabea9f3ffb88f7b9d6a1 ([open](https://github.com/n8n-io/n8n/blob/5dd92c6b9490b02243ab2eeedee4b06006555460/packages/nodes-base/nodes/Code/Code.node.ts#L90))
- `packages/nodes-base/package.json:898` sha256 10a43d39cfd1af0faf1fad3220a09a15af546f2b733da77205a9f31e7ec54725 ([open](https://github.com/n8n-io/n8n/blob/5dd92c6b9490b02243ab2eeedee4b06006555460/packages/nodes-base/package.json#L898))
