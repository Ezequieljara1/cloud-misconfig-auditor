#!/usr/bin/env bash
# Exporta (SOLO LECTURA) la configuracion de tu suscripcion para auditarla offline.
# Requiere: az login y permisos de lectura (Reader). No modifica nada.
# Uso: ./scripts/collect_azure.sh [directorio_salida]
#
# AVISO: revisa y anonimiza el contenido antes de compartirlo; contiene nombres e IDs reales.
set -euo pipefail

OUT="${1:-export}"
mkdir -p "$OUT"

echo ">> NSG"
az network nsg list -o json > "$OUT/nsgs.json"

echo ">> Storage accounts"
az storage account list -o json > "$OUT/storage_accounts.json"

echo ">> Key Vaults"
{
  echo "["
  first=1
  for name in $(az keyvault list --query "[].name" -o tsv | tr -d '\r'); do
    [ "$first" -eq 0 ] && echo ","
    first=0
    az keyvault show --name "$name" -o json
  done
  echo "]"
} > "$OUT/key_vaults.json"

echo ">> Registro de MFA (Microsoft Graph; requiere permisos de lectura de reportes)"
az rest --method get \
  --url "https://graph.microsoft.com/v1.0/reports/authenticationMethods/userRegistrationDetails" \
  -o json > "$OUT/users.json" || echo "   (omitido: sin permisos; el resto de reglas funciona igual)"

echo "Listo. Ejecuta: python -m cloud_auditor -i $OUT"
