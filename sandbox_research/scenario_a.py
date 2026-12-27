"""Scenario A: model risks from writable executable memory and code mutation.

This module deliberately does not generate or execute self-modifying code.
It evaluates declarative policy facts supplied by the operator.
"""
from .models import Finding

def analyze(policy: dict) -> list[Finding]:
    findings = []
    wx = bool(policy.get("writable_executable_memory", False))
    code_mutable = bool(policy.get("code_pages_mutable_after_load", False))
    allowlist = bool(policy.get("opcode_allowlist", False))
    read_syscall = bool(policy.get("read_syscall_available", False))

    if wx:
        findings.append(Finding(
            "A", "critical", "Writable-executable memory is permitted",
            "A process can have memory that is writable and executable at the same time. "
            "This weakens the value of static opcode restrictions.",
            "Enforce W^X; prohibit simultaneous write and execute permissions and "
            "audit all executable-memory transitions.",
            {"writable_executable_memory": True}
        ))
    if code_mutable:
        findings.append(Finding(
            "A", "high", "Executable code can be modified after load",
            "Post-load code mutation can invalidate assumptions made by a one-time "
            "opcode inspection.",
            "Make code pages immutable after relocation; monitor mprotect, mmap, "
            "memfd and JIT transitions.",
            {"code_pages_mutable_after_load": True}
        ))
    if allowlist and (wx or code_mutable):
        findings.append(Finding(
            "A", "high", "Opcode allowlist may not be a sufficient control",
            "An opcode allowlist is only meaningful if the bytes being executed "
            "remain the bytes that were inspected.",
            "Bind verification to immutable executable pages and enforce policy "
            "at the execution boundary.",
            {"opcode_allowlist": True, "wx": wx, "code_mutable": code_mutable}
        ))
    if read_syscall and allowlist:
        findings.append(Finding(
            "A", "info", "Read capability is present alongside opcode filtering",
            "A permitted read operation can introduce runtime data. Whether that "
            "data can become executable depends on memory permissions and control flow.",
            "Constrain file descriptors, input provenance, executable mappings, "
            "and syscall arguments independently.",
            {"read_syscall_available": True}
        ))
    if not findings:
        findings.append(Finding(
            "A", "info", "No modeled self-modification risk detected",
            "The supplied policy does not declare writable-executable memory or "
            "post-load code mutation. This is not proof that runtime behavior is safe.",
            "Validate actual mappings and transitions at runtime.",
            {"writable_executable_memory": wx, "code_pages_mutable_after_load": code_mutable}
        ))
    return findings
