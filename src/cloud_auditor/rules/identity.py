from __future__ import annotations

from typing import Any, List

from ..models import Finding
from ..utils import get


def check(users: List[Any]) -> List[Finding]:
    """Usa el formato de Microsoft Graph: reports/authenticationMethods/userRegistrationDetails."""
    findings: List[Finding] = []
    for user in users:
        upn = user.get("userPrincipalName", "(desconocido)")
        if get(user, "isMfaRegistered") is not False:
            continue
        if get(user, "isAdmin") is True:
            findings.append(Finding(
                "IAM-001", "CRITICAL", "Usuario", upn,
                "Administrador sin MFA registrado",
                "Una cuenta privilegiada sin segundo factor es un objetivo directo de ataque.",
                "Exige MFA con Conditional Access para roles de administrador.", ["A.8.2", "A.8.5"]))
        else:
            findings.append(Finding(
                "IAM-002", "HIGH", "Usuario", upn,
                "Usuario sin MFA registrado",
                "La cuenta depende solo de contrasena.",
                "Exige registro de MFA y una politica de Conditional Access para todos los usuarios.", ["A.8.5"]))
    return findings
