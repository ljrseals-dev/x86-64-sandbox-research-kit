"""Scenario C: vDSO and syscall-policy coverage inventory.

This module inventories whether the Linux vDSO is mapped. It intentionally does
not search for syscall gadgets, disclose offsets, or invoke indirect syscall paths.
"""
from pathlib import Path
from .models import Finding

def vdso_mapped(maps_path: str = "/proc/self/maps") -> bool | None:
    try:
        return any("[vdso]" in line for line in Path(maps_path).read_text().splitlines())
    except (OSError, PermissionError):
        return None

def analyze(policy: dict, maps_path: str = "/proc/self/maps") -> list[Finding]:
    mapped = vdso_mapped(maps_path)
    findings = []
    if mapped is True:
        findings.append(Finding(
            "C", "info", "vDSO mapping is present",
            "The current inspection process sees a vDSO mapping. Its presence is "
            "normal on Linux and does not itself demonstrate a bypass.",
            "Ensure syscall restrictions are enforced by the kernel and are applied "
            "to every relevant thread; do not rely on scanning only the main ELF image.",
            {"vdso_mapped": True}
        ))
    elif mapped is False:
        findings.append(Finding(
            "C", "info", "No vDSO mapping observed",
            "The inspected maps file contains no [vdso] entry.",
            "Confirm the observation belongs to the target process and namespace.",
            {"vdso_mapped": False}
        ))
    else:
        findings.append(Finding(
            "C", "low", "vDSO mapping state unavailable",
            "The maps file could not be read.",
            "Collect mapping metadata from an authorized runtime monitor.",
            {"vdso_mapped": None}
        ))
    if policy.get("static_binary_scan_is_only_syscall_control", False):
        findings.append(Finding(
            "C", "high", "Syscall control depends only on static binary scanning",
            "Scanning the main executable cannot establish that all system-call "
            "transitions are controlled.",
            "Use kernel-enforced seccomp and audit architecture, thread inheritance, "
            "exec transitions, and policy installation failures.",
            {"static_binary_scan_is_only_syscall_control": True}
        ))
    return findings
