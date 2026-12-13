from __future__ import annotations

from typing import Any, List

from ..models import Finding
from ..utils import as_list, covers, get, parse_port_range

INTERNET_SOURCES = {"*", "0.0.0.0/0", "::/0", "internet", "any"}
MANAGEMENT_PORTS = {22: "SSH", 3389: "RDP", 5985: "WinRM", 5986: "WinRM (HTTPS)"}
DATABASE_PORTS = {1433: "SQL Server", 3306: "MySQL", 5432: "PostgreSQL", 1521: "Oracle", 27017: "MongoDB"}
ISO = ["A.8.20", "A.8.22"]


def _sources(rule: Any) -> List[str]:
    values = as_list(get(rule, "sourceAddressPrefix")) + as_list(get(rule, "sourceAddressPrefixes"))
    return [str(v).strip().lower() for v in values]


def _port_ranges(rule: Any):
    values = as_list(get(rule, "destinationPortRange")) + as_list(get(rule, "destinationPortRanges"))
    ranges = []
    for value in values:
        try:
            ranges.append(parse_port_range(value))
        except ValueError:
            continue  # valor no numerico: se ignora
    return ranges


def _is(rule: Any, key: str, expected: str) -> bool:
    return str(get(rule, key, default="")).lower() == expected.lower()


def check(nsgs: List[Any]) -> List[Finding]:
    findings: List[Finding] = []
    for nsg in nsgs:
        name = nsg.get("name", "(sin nombre)")
        rules = as_list(get(nsg, "securityRules", default=[]))
        has_explicit_deny = False

        for rule in rules:
            rname = rule.get("name", "(sin nombre)")
            if not _is(rule, "direction", "Inbound"):
                continue

            if _is(rule, "access", "Deny"):
                if "*" in _sources(rule) and any(r == (0, 65535) for r in _port_ranges(rule)):
                    has_explicit_deny = True
                continue

            if not _is(rule, "access", "Allow"):
                continue
            if not (set(_sources(rule)) & INTERNET_SOURCES):
                continue

            ranges = _port_ranges(rule)

            if any(r == (0, 65535) for r in ranges):
                findings.append(Finding(
                    "NSG-002", "CRITICAL", "NSG", name,
                    "Todos los puertos abiertos a Internet",
                    f"La regla '{rname}' permite trafico entrante en cualquier puerto desde Internet.",
                    "Elimina la regla o limita origen y puertos al minimo necesario.", ISO))
                continue

            for port, label in MANAGEMENT_PORTS.items():
                if covers(ranges, port):
                    findings.append(Finding(
                        "NSG-001", "CRITICAL", "NSG", name,
                        f"Puerto de administracion {port} ({label}) expuesto a Internet",
                        f"La regla '{rname}' permite acceso desde Internet al puerto {port}.",
                        "Restringe el origen a una IP /32 de administracion o usa Azure Bastion/JIT.", ISO))
            for port, label in DATABASE_PORTS.items():
                if covers(ranges, port):
                    findings.append(Finding(
                        "NSG-003", "HIGH", "NSG", name,
                        f"Puerto de base de datos {port} ({label}) expuesto a Internet",
                        f"La regla '{rname}' permite acceso desde Internet al puerto {port}.",
                        "Permite solo desde la subred de aplicacion y considera Private Endpoint.", ISO))

        if not has_explicit_deny:
            findings.append(Finding(
                "NSG-004", "LOW", "NSG", name,
                "Sin regla explicita Deny-All-Inbound",
                "No hay una regla de denegacion entrante explicita; depende solo de las reglas por defecto.",
                "Agrega una regla Deny de prioridad baja (p. ej. 4096) como evidencia auditable.", ISO))
    return findings
