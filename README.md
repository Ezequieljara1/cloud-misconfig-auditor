# Cloud Misconfiguration Auditor

![CI](https://github.com/Ezequieljara1/cloud-misconfig-auditor/actions/workflows/ci.yml/badge.svg)

**ES** · Herramienta en Python (sin dependencias externas) que analiza exportaciones JSON de Azure y detecta malas configuraciones de seguridad: puertos expuestos en NSG, almacenamiento público, Key Vault sin protecciones y usuarios sin MFA. Genera reportes en CSV, JSON y HTML, y cada hallazgo incluye su remediación y el control de ISO/IEC 27001:2022 relacionado.

**EN** · A dependency-free Python tool that audits Azure JSON exports for security misconfigurations (exposed NSG ports, public storage, unprotected Key Vaults, users without MFA) and produces CSV, JSON and HTML reports with remediation guidance and ISO/IEC 27001:2022 mapping.

## Por qué existe
Revisar configuraciones a mano en el portal no escala ni deja evidencia. Este auditor automatiza esa revisión: es **solo lectura**, funciona **offline** sobre archivos exportados y se puede integrar en CI con `--fail-on`.

## Estado
- Reglas y reportes **probados con datos de ejemplo** (12 pruebas automatizadas en CI).
- El script de recolección (`scripts/collect_azure.sh`) **aún no ha sido probado contra un tenant real**. Está pendiente de validar cuando tenga acceso a una suscripción.

## Reglas (v0.1)
| ID | Severidad | Detecta |
|---|---|---|
| NSG-001 | Crítica | Puertos de administración (22, 3389, 5985, 5986) abiertos a Internet |
| NSG-002 | Crítica | Todos los puertos abiertos a Internet |
| NSG-003 | Alta | Puertos de base de datos (1433, 3306, 5432, 1521, 27017) abiertos a Internet |
| NSG-004 | Baja | NSG sin regla explícita Deny-All-Inbound |
| STG-001 | Alta | Acceso público a blobs permitido |
| STG-002 | Alta | HTTPS no obligatorio |
| STG-003 | Media | TLS mínimo débil (1.0 / 1.1) |
| STG-004 | Media | Firewall de red abierto (`defaultAction=Allow`) |
| STG-005 | Media | Acceso con clave compartida habilitado |
| KV-001 | Media | Purge protection no habilitado |
| KV-002 | Media | Soft delete deshabilitado |
| KV-003 | Media | Sin autorización por RBAC |
| KV-004 | Media | Firewall de red abierto |
| IAM-001 | Crítica | Administrador sin MFA registrado |
| IAM-002 | Alta | Usuario sin MFA registrado |

Detalle y mapeo a ISO 27001 en [docs/rules.md](docs/rules.md).

## Uso rápido
Requiere Python 3.9 o superior.

```bash
git clone https://github.com/Ezequieljara1/cloud-misconfig-auditor.git
cd cloud-misconfig-auditor

# Probar con los datos de ejemplo (nada de Azure necesario)
python -m pip install -e .
python -m cloud_auditor -i samples/insecure -o reports
```

Abre `reports/report.html` en el navegador.

### Opciones
```
-i, --input     Directorio con los JSON exportados (obligatorio)
-o, --output    Directorio de reportes (default: reports)
-f, --format    csv json html (default: todos)
--fail-on       low | medium | high | critical -> devuelve código 1 si hay hallazgos de ese nivel o mayor
```

### Archivos de entrada (todos opcionales, al menos uno)
| Archivo | Cómo obtenerlo |
|---|---|
| `nsgs.json` | `az network nsg list -o json` |
| `storage_accounts.json` | `az storage account list -o json` |
| `key_vaults.json` | `az keyvault show` por cada vault (lista de objetos) |
| `users.json` | Microsoft Graph `userRegistrationDetails` |

`scripts/collect_azure.sh` ejecuta todos estos comandos de lectura. Ojo: **las exportaciones reales contienen nombres e IDs de tu entorno; no las subas a GitHub** (el `.gitignore` ya excluye `export/` y `reports/`).

> En PowerShell, si redirigiste con `>`, el archivo queda en UTF-16; el auditor lo soporta.

## Ejemplo de resultado
Sobre `samples/insecure` (datos ficticios con errores a propósito):
```
Hallazgos: 16
  CRITICAL  4
  HIGH      4
  MEDIUM    7
  LOW       1
```
Sobre `samples/secure` (equivalente a la configuración de [azure-secure-landing-zone](https://github.com/Ezequieljara1/azure-secure-landing-zone)): **0 hallazgos**.

## Pruebas
```bash
pip install -r requirements-dev.txt
pytest -q
```

## Limitaciones conocidas
- NSG: no evalúa la prioridad entre reglas (una regla Allow puede estar anulada por un Deny de menor número) ni etiquetas de servicio distintas de Internet.
- Identidad: no sigue la paginación de Graph (`@odata.nextLink`) en tenants grandes.
- Solo Azure por ahora; no sustituye a Defender for Cloud, Prowler ni a una auditoría formal.
- El mapeo a ISO 27001 es orientativo.

## Hoja de ruta
- [ ] Validar el colector contra una suscripción real
- [ ] Reglas para SQL, App Service y Defender for Cloud
- [ ] Evaluación de prioridad de reglas NSG
- [ ] Módulo equivalente para AWS (S3, Security Groups, IAM)
- [ ] Salida SARIF para GitHub Code Scanning

## Autor
**Exequiel Neptali Quispe Jara** · Cloud Security · Arequipa, Perú
