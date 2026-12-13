from __future__ import annotations

from typing import Any, List

from ..models import Finding
from ..utils import get

WEAK_TLS = {"tls1_0", "tls1_1"}


def check(accounts: List[Any]) -> List[Finding]:
    findings: List[Finding] = []
    for acc in accounts:
        name = acc.get("name", "(sin nombre)")

        if get(acc, "allowBlobPublicAccess") is True:
            findings.append(Finding(
                "STG-001", "HIGH", "Storage", name,
                "Acceso publico a blobs permitido",
                "La cuenta permite que los contenedores se configuren con acceso anonimo.",
                "Establece allowBlobPublicAccess=false.", ["A.8.3"]))

        if get(acc, "enableHttpsTrafficOnly", "supportsHttpsTrafficOnly") is False:
            findings.append(Finding(
                "STG-002", "HIGH", "Storage", name,
                "No se exige HTTPS",
                "La cuenta acepta trafico sin cifrar en transito.",
                "Activa 'Secure transfer required' (supportsHttpsTrafficOnly=true).", ["A.8.24"]))

        tls = str(get(acc, "minimumTlsVersion", default="")).lower()
        if tls in WEAK_TLS:
            findings.append(Finding(
                "STG-003", "MEDIUM", "Storage", name,
                f"Version minima de TLS debil ({tls.upper()})",
                "La cuenta acepta versiones de TLS obsoletas.",
                "Configura minimumTlsVersion=TLS1_2.", ["A.8.24"]))

        rules = get(acc, "networkRuleSet", "networkAcls", default={})
        if str(get(rules, "defaultAction", default="")).lower() == "allow":
            findings.append(Finding(
                "STG-004", "MEDIUM", "Storage", name,
                "Firewall de red abierto (defaultAction=Allow)",
                "La cuenta es accesible desde todas las redes.",
                "Usa defaultAction=Deny y permite solo redes, IP o Private Endpoints necesarios.", ["A.8.20"]))

        if get(acc, "allowSharedKeyAccess") is True:
            findings.append(Finding(
                "STG-005", "MEDIUM", "Storage", name,
                "Acceso con clave compartida habilitado",
                "Las claves de cuenta permiten acceso total y no quedan ligadas a una identidad.",
                "Deshabilita allowSharedKeyAccess y usa autenticacion con Entra ID (RBAC).", ["A.8.5"]))
    return findings
