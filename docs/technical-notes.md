# Technical notes

## A — Self-modifying code and opcode allowlists

A static opcode allowlist evaluates bytes at a point in time. If executable
pages can later be modified, the inspected bytes may no longer correspond to
the executed bytes. W^X reduces this risk by preventing a page from being
writable and executable simultaneously. It is not sufficient by itself if
permission transitions are unconstrained or a JIT is trusted incorrectly.

The analyzer therefore checks policy declarations for writable-executable
memory, mutable code pages, opcode allowlists, and input-reading capability.
It does not assemble or run code.

## B — Prefixes and signature-based scanning

A literal search for `0f 05` is not a semantic decoder. x86 instructions have
prefixes and variable-length encodings; scanners that only search for one byte
pattern can produce false confidence. The included scanner is intentionally
simple and labels a negative result as inconclusive.

A CPU-level instruction interpretation and a kernel syscall policy are
different layers. Seccomp evaluates syscall metadata at the kernel boundary;
a user-mode byte signature does not replace it. A prefix trick does not defeat
a correctly installed kernel seccomp filter.

## C — vDSO and syscall policy

Linux commonly maps a vDSO into processes to provide selected services without
a traditional syscall transition in some cases. Presence of the vDSO is normal.
A policy that scans only the main executable cannot claim complete syscall
control. Enforce restrictions in the kernel and audit all threads and process
transitions. This package only inventories the mapping; it does not locate or
invoke gadgets.
