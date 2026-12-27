# x86-64 Sandbox Security Research Kit

A defensive, offline-first research package for Linux x86-64 sandbox assurance.
It models three classes of sandbox weakness and emits machine-readable findings
for integration into an agentic operating system.

## Safety and scope

This repository is an **analysis and validation harness**, not an escape toolkit.
It does not execute shellcode, generate executable payloads, bypass seccomp, or
invoke syscall gadgets. Byte sequences are inert fixtures used to test scanners.
Run it only on systems and artifacts you are authorized to assess.

## Research scenarios

| Scenario | Research question | Included implementation |
|---|---|---|
| A. Self-modifying code | Can writable executable memory and code mutation undermine an opcode allowlist? | Static policy checks, W^X checks, mutation-risk model |
| B. Prefixed syscall encodings | Can a byte-signature scanner miss semantically equivalent instruction encodings? | Conservative signature scanner and prefix-awareness test fixtures |
| C. vDSO gadget reuse | Does a policy incorrectly assume all syscall transitions originate from a `syscall` byte sequence in the main executable? | vDSO presence inventory and policy coverage checks; no gadget extraction or invocation |

## Requirements

- Python 3.10+
- Linux recommended for optional `/proc/self/maps` inspection
- No third-party dependencies

## Quick start

```bash
python -m sandbox_research.cli selftest
python -m sandbox_research.cli analyze fixtures/sample_policy.json
python -m unittest discover -s tests -v
```

Output is JSON by default. Add `--pretty` for formatted output.

## Agentic OS integration

The CLI exits non-zero when the self-test fails or a policy has high-risk
configuration. The JSON schema is documented in `docs/agent-integration.md`.
Treat findings as evidence, not proof of exploitability. A clean scan is not a
security guarantee.

## Repository layout

```text
.
├── sandbox_research/
│   ├── __init__.py
│   ├── cli.py
│   ├── models.py
│   ├── scenario_a.py
│   ├── scenario_b.py
│   ├── scenario_c.py
│   └── report.py
├── fixtures/
│   └── sample_policy.json
├── tests/
│   ├── test_scenario_a.py
│   ├── test_scenario_b.py
│   └── test_scenario_c.py
├── docs/
│   ├── threat-model.md
│   ├── technical-notes.md
│   ├── defenses.md
│   └── agent-integration.md
├── .github/workflows/ci.yml
├── LICENSE
└── pyproject.toml
```

## Limitations

This is a policy-analysis starter kit. It is not a complete x86 decoder, ELF
loader, seccomp verifier, or runtime memory monitor. For production assurance,
combine it with a trusted disassembler, kernel-level policy inspection, process
confinement, and independent review.
