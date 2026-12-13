from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import List

SEVERITY_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


@dataclass
class Finding:
    rule_id: str
    severity: str
    resource_type: str
    resource_name: str
    title: str
    detail: str
    remediation: str
    iso_controls: List[str] = field(default_factory=list)

    def to_row(self) -> dict:
        row = asdict(self)
        row["iso_controls"] = "; ".join(self.iso_controls)
        return row


def severity_at_least(severity: str, threshold: str) -> bool:
    return SEVERITY_ORDER[severity] >= SEVERITY_ORDER[threshold]
