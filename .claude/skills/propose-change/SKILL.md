---
name: propose-change
description: Record a proposed change to a frozen Sudarshan item (workflow, specs, schemas, ADRs, stack, rules) in logs/PROPOSALS.md and stop for Rudra's decision. Use whenever a task seems to need something frozen changed.
---
Never edit the frozen item itself. Instead:

1. Read `logs/PROPOSALS.md` and pick the next `PROP-###` number.
2. Append a proposal using the template there: problem, evidence (test output, metric, doc link), proposed change, files and docs affected, impact on other Sudarshan parts, how it would be tested. Status: open.
3. Note the proposal ID in the current task log under "Unknowns and questions".
4. Tell Rudra in 3–5 lines: what's blocked, the proposal ID, the options, and your recommendation.
5. Stop work that depends on it. Continue only with parts of the task that don't.
