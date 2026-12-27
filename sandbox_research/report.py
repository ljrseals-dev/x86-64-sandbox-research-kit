import json
from datetime import datetime, timezone

def make_report(findings, source="policy"):
    levels = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    highest = max((levels.get(f.severity, 0) for f in findings), default=0)
    return {
        "schema_version": "1.0",
        "tool": "x86_64-sandbox-research-kit",
        "source": source,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "finding_count": len(findings),
            "highest_severity": next((k for k, v in levels.items() if v == highest), "info"),
            "status": "REVIEW_REQUIRED" if highest >= 3 else "NO_HIGH_RISK_FINDING"
        },
        "findings": [f.to_dict() for f in findings],
        "limitations": [
            "Declarative policy analysis only; supplied facts are not independently verified.",
            "No payload execution, sandbox escape, or seccomp bypass is attempted.",
            "A clean report is not proof of security."
        ]
    }

def dumps(report, pretty=False):
    return json.dumps(report, indent=2 if pretty else None, sort_keys=True)
