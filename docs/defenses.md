# Defensive controls

## Memory and code integrity
- Enforce W^X and prohibit writable-executable mappings by default.
- Restrict `mmap`, `mprotect`, `pkey_mprotect`, `memfd_create`, and executable
  file-backed mappings according to workload needs.
- Seal immutable code artifacts where supported.
- Constrain JIT engines; separate compilation from execution where practical.
- Monitor executable mapping creation and permission transitions.

## Syscall boundary
- Use kernel-enforced seccomp filters with explicit allowlists.
- Validate architecture and syscall-number handling in filters.
- Install filters before processing untrusted input; fail closed on errors.
- Ensure thread synchronization and inheritance behavior meet the threat model.
- Use namespaces, capabilities, cgroups, and LSM policy as defense in depth.

## Static analysis
- Use a maintained x86-64 decoder rather than byte-pattern matching alone.
- Analyze all executable ELF segments and relevant shared objects.
- Treat indirect control flow and dynamically mapped code as coverage concerns.
- Never interpret absence of a signature as proof of absence of behavior.

## Operational assurance
- Record kernel version, policy hash, executable hash, and test result.
- Keep a negative test suite for denied syscalls and executable-memory changes.
- Run tests in disposable VMs or dedicated CTF environments.
- Preserve logs and exact reproduction steps.
