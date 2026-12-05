---
paths:
  - "services/shield/**"
  - "services/reasoner/**"
  - "services/context/**"
  - "services/delivery/**"
---
# Guardrail rules (OWASP LLM Top 10: LLM01, LLM02, LLM05, LLM06)
- Event text is untrusted. Put it only inside the `<untrusted_event>` block of the prompt and tell the model it is data.
- The Reasoner gets no tools that write, fetch URLs or run code.
- Every Reasoner answer is validated by `services/shield` (JSON schema + policy rules) before use. A failure goes to `review.queue`, never retried blindly.
- `action` must be "suggest". Any other value is rejected.
- Adding a new policy rule? Add red-team cases to `services/shield/tests/redteam/` in the same change.
- The GitHub App permissions in `deploy/github-app.yaml` must never include merge, admin or workflow scopes.
