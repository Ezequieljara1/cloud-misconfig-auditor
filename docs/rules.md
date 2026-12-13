# Catálogo de reglas

Cada regla incluye severidad, qué comprueba, por qué importa y su remediación.
El mapeo a ISO/IEC 27001:2022 es orientativo (guía de aprendizaje, no auditoría formal).

| ID | Sev. | Qué comprueba | Por qué importa | Remediación | ISO 27001 |
|---|---|---|---|---|---|
| NSG-001 | Crítica | Regla Allow entrante desde Internet a 22/3389/5985/5986 | Superficie directa de fuerza bruta y ransomware | IP /32 de administración, Bastion o JIT | A.8.20, A.8.22 |
| NSG-002 | Crítica | Allow entrante desde Internet a cualquier puerto | Anula la segmentación de red | Eliminar o acotar origen y puertos | A.8.20, A.8.22 |
| NSG-003 | Alta | Allow entrante desde Internet a puertos de BD | Exposición de datos | Permitir solo desde subred de aplicación / Private Endpoint | A.8.20, A.8.22 |
| NSG-004 | Baja | Sin Deny-All-Inbound explícito | Falta evidencia auditable | Regla Deny prioridad 4096 | A.8.20, A.8.22 |
| STG-001 | Alta | `allowBlobPublicAccess=true` | Fuga de datos por contenedores anónimos | Deshabilitar | A.8.3 |
| STG-002 | Alta | HTTPS no obligatorio | Tráfico sin cifrar | `supportsHttpsTrafficOnly=true` | A.8.24 |
| STG-003 | Media | TLS 1.0/1.1 | Protocolos obsoletos | `minimumTlsVersion=TLS1_2` | A.8.24 |
| STG-004 | Media | `defaultAction=Allow` | Accesible desde cualquier red | Deny + redes permitidas | A.8.20 |
| STG-005 | Media | `allowSharedKeyAccess=true` | Claves no ligadas a identidad | Usar Entra ID / RBAC | A.8.5 |
| KV-001 | Media | Sin purge protection | Borrado definitivo de secretos | Habilitar (irreversible) | A.8.24 |
| KV-002 | Media | Sin soft delete | No recuperable | Habilitar | A.8.24 |
| KV-003 | Media | Sin RBAC | Access policies difíciles de gobernar | `enableRbacAuthorization=true` | A.5.15 |
| KV-004 | Media | `defaultAction=Allow` | Accesible desde cualquier red | Deny + Private Endpoint | A.8.20 |
| IAM-001 | Crítica | Admin con `isMfaRegistered=false` | Cuenta privilegiada vulnerable | Conditional Access con MFA | A.8.2, A.8.5 |
| IAM-002 | Alta | Usuario con `isMfaRegistered=false` | Solo contraseña | Exigir registro de MFA | A.8.5 |

## Cómo agregar una regla
1. Crea o edita un módulo en `src/cloud_auditor/rules/` con una función `check(recursos) -> list[Finding]`.
2. Regístrala en `rules/__init__.py` si es un tipo de recurso nuevo.
3. Agrega un caso en `samples/insecure` y verifica que `samples/secure` siga con 0 hallazgos.
4. Añade una prueba en `tests/`.
