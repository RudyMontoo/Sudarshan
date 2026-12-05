---
paths:
  - "deploy/**"
  - "**/Dockerfile"
  - "**/*.yaml"
---
# Kubernetes and container rules
- Every container runs as non-root with a read-only root filesystem and explicit CPU/memory requests and limits.
- Every namespace has a default-deny NetworkPolicy; allow only the flows in docs/ARCHITECTURE.md.
- Fix Forge sandbox Jobs: no network, `activeDeadlineSeconds` set, `ttlSecondsAfterFinished` set, no service account token.
- Pin image tags by digest in Helm values for anything outside dev.
- Never put secrets in values files; reference Kubernetes Secrets.
