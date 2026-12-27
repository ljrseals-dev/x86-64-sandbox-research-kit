# Agent integration contract

Invoke the CLI as a subprocess with a read-only policy artifact:

```bash
python -m sandbox_research.cli analyze policy.json
```

The output schema is stable at `schema_version: "1.0"`.

## Required agent behavior
- Treat `critical` and `high` as blocking review findings.
- Treat `low` and `info` as observations, not passes.
- Preserve `source`, `generated_at`, findings, and limitations.
- Do not convert `NO_HIGH_RISK_FINDING` into `SECURE` or `VERIFIED`.
- Require human approval before changing host security configuration.
- Keep tool execution offline unless a separate approved workflow is used.

## Suggested orchestration states
`DISCOVERED -> ANALYZED -> REVIEW_REQUIRED -> APPROVED_FOR_TEST`
or
`DISCOVERED -> ANALYZED -> NO_HIGH_RISK_FINDING -> HUMAN_REVIEW`

A policy analyzer is not an authorization engine. It must not grant execution
permissions or weaken sandbox controls.
