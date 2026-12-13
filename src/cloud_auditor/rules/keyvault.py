from __future__ import annotations

from typing import Any, List

from ..models import Finding
from ..utils import get


def check(vaults: List[Any]) -> List[Finding]:
    findings: List[Finding] = []
    for kv in vaults:
        name = kv.get("name", "(sin nombre)")

        if get(kv, "enableSoftDelete") is False:
            findings.append(Finding(
                "KV-002", "MEDIUM", "KeyVault", name,
                "Soft delete deshabilitado",
                "Un secreto o clave borrado no se puede recuperar.",
                "Habilita soft delete con retencion adecuada (p. ej. 90 dias).", ["A.8.24"]))

        if get(kv, "enablePurgeProtection") is not True:
            findings.append(Finding(
                "KV-001", "MEDIUM", "KeyVault", name,
                "Purge protection no habilitado",
                "Un usuario con permisos podria eliminar definitivamente el vault y sus secretos.",
                "Habilita enablePurgeProtection (es irreversible; verifica el impacto antes).", ["A.8.24"]))

        if get(kv, "enableRbacAuthorization") is not True:
            findings.append(Finding(
                "KV-003", "MEDIUM", "KeyVault", name,
                "Autorizacion por RBAC no habilitada",
                "El vault usa access policies, mas dificiles de auditar y gobernar.",
                "Cambia a enableRbacAuthorization=true y asigna roles por grupo.", ["A.5.15"]))

        acls = get(kv, "networkAcls", default={})
        if str(get(acls, "defaultAction", default="")).lower() == "allow":
            findings.append(Finding(
                "KV-004", "MEDIUM", "KeyVault", name,
                "Firewall de red abierto (defaultAction=Allow)",
                "El vault es accesible desde cualquier red.",
                "Usa defaultAction=Deny y Private Endpoint o IP permitidas.", ["A.8.20"]))
    return findings
