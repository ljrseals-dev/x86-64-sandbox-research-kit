# Threat model

## Assets
- Host kernel integrity and availability
- Tenant/process isolation
- Secrets and file descriptors outside the sandbox
- Integrity of agent tools and their execution environment

## Trust boundaries
1. Untrusted input entering a sandboxed process
2. User-mode code versus kernel syscall boundary
3. Executable memory versus writable data memory
4. Main ELF image versus shared mappings such as the vDSO
5. Static inspection versus runtime enforcement

## Adversary assumptions
The analysis considers a process that may control its input and influence its
own memory and control flow, but does not assume kernel compromise. The kit
does not implement exploit payloads.

## Security objectives
- No writable+executable pages unless explicitly justified and constrained
- Kernel-enforced syscall policy
- Complete policy coverage for all threads and relevant process transitions
- Fail-closed policy installation
- Evidence-backed monitoring of executable-memory changes

## Non-goals
Kernel exploitation, privilege escalation, payload construction, gadget hunting,
or bypass implementation.
