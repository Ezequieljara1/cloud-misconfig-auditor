from __future__ import annotations

from typing import Any, Dict, List

from ..models import Finding
from . import identity, keyvault, nsg, storage

CHECKS = {
    "nsgs": nsg.check,
    "storage": storage.check,
    "keyvaults": keyvault.check,
    "users": identity.check,
}


def run_all(data: Dict[str, List[Any]]) -> List[Finding]:
    findings: List[Finding] = []
    for key, check in CHECKS.items():
        findings.extend(check(data.get(key, [])))
    return findings
