from dataclasses import asdict, dataclass
from typing import Any

@dataclass
class Finding:
    scenario: str
    severity: str
    title: str
    detail: str
    recommendation: str
    evidence: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
