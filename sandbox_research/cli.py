import argparse
import json
import sys
from pathlib import Path
from .scenario_a import analyze as analyze_a
from .scenario_b import analyze as analyze_b
from .scenario_c import analyze as analyze_c
from .scenario_b import scan_bytes
from .report import make_report, dumps

def run_selftest():
    from .scenario_a import analyze as a
    from .scenario_b import analyze as b
    from .scenario_c import analyze as c
    sample = {
        "writable_executable_memory": True,
        "code_pages_mutable_after_load": True,
        "opcode_allowlist": True,
        "read_syscall_available": True,
        "signature_only_syscall_filter": True,
        "static_binary_scan_is_only_syscall_control": True
    }
    findings = a(sample) + b(sample) + c(sample)
    assert any(x.severity == "critical" for x in findings)
    assert len(scan_bytes(bytes.fromhex("90900f05c3"))) == 1
    assert len(scan_bytes(bytes.fromhex("9090c3"))) == 1
    return {"status": "PASS", "checks": 5, "finding_count": len(findings)}

def main():
    parser = argparse.ArgumentParser(description="Offline x86-64 sandbox policy analyzer")
    sub = parser.add_subparsers(dest="command", required=True)
    p_an = sub.add_parser("analyze", help="Analyze a declarative JSON policy")
    p_an.add_argument("policy", type=Path)
    p_an.add_argument("--pretty", action="store_true")
    p_scan = sub.add_parser("scan-fixture", help="Scan an inert binary fixture for literal signature")
    p_scan.add_argument("file", type=Path)
    p_scan.add_argument("--pretty", action="store_true")
    p_test = sub.add_parser("selftest", help="Run built-in offline checks")
    p_test.add_argument("--pretty", action="store_true")
    args = parser.parse_args()

    if args.command == "selftest":
        result = run_selftest()
        print(json.dumps(result, indent=2 if args.pretty else None))
        return 0 if result["status"] == "PASS" else 1

    if args.command == "analyze":
        policy = json.loads(args.policy.read_text())
        findings = analyze_a(policy)
        findings += analyze_b(policy)
        findings += analyze_c(policy)
        report = make_report(findings, str(args.policy))
    else:
        report = make_report(scan_bytes(args.file.read_bytes()), str(args.file))
    print(dumps(report, args.pretty))
    return 0

if __name__ == "__main__":
    sys.exit(main())
