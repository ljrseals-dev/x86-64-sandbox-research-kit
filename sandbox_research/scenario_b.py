"""Scenario B: conservative syscall-signature scanner.

The fixture scanner detects literal syscall opcode bytes and flags the broader
design weakness of relying on a single byte signature. It does not decode,
rewrite, or produce executable instruction sequences.
"""
from .models import Finding

SYSCALL_BYTES = bytes.fromhex("0f05")

def scan_bytes(data: bytes) -> list[Finding]:
    findings = []
    offset = data.find(SYSCALL_BYTES)
    if offset >= 0:
        findings.append(Finding(
            "B", "medium", "Literal syscall signature found",
            "The byte stream contains the common x86-64 syscall opcode encoding.",
            "Review the containing function and enforce syscall policy at the kernel "
            "boundary; do not treat byte scanning as a sandbox.",
            {"offset": offset, "signature": "0f05"}
        ))
    else:
        findings.append(Finding(
            "B", "low", "Literal syscall signature not found",
            "No literal 0f 05 sequence was found. A negative byte search does not "
            "establish that the artifact cannot perform a system call.",
            "Use instruction-aware analysis and kernel-enforced controls such as "
            "seccomp; test scanner coverage against a maintained decoder corpus.",
            {"signature": "0f05", "matches": 0}
        ))
    return findings

def analyze(policy: dict) -> list[Finding]:
    if policy.get("signature_only_syscall_filter", False):
        return [Finding(
            "B", "critical", "Syscall control relies on byte signatures",
            "A raw byte-pattern check is not a semantic instruction or syscall policy. "
            "It can miss alternate encodings, indirect control flow, or transitions "
            "outside the scanned region.",
            "Use kernel-enforced seccomp with an explicit syscall allowlist, audit "
            "architecture handling, and retain static scanning only as defense-in-depth.",
            {"signature_only_syscall_filter": True}
        )]
    return [Finding(
        "B", "info", "No signature-only syscall filter declared",
        "The supplied policy does not claim to rely solely on a byte signature.",
        "Verify the actual kernel policy and all process/thread coverage.",
        {"signature_only_syscall_filter": False}
    )]
