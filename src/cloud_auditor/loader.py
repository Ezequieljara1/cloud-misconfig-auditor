from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .utils import as_list

# nombre logico -> archivo esperado dentro del directorio de entrada
INPUT_FILES = {
    "nsgs": "nsgs.json",
    "storage": "storage_accounts.json",
    "keyvaults": "key_vaults.json",
    "users": "users.json",
}


class InputError(Exception):
    pass


def _read_json(path: Path) -> Any:
    raw = path.read_bytes()
    # PowerShell (>) puede guardar en UTF-16; se admiten ambas codificaciones.
    for encoding in ("utf-8-sig", "utf-16"):
        try:
            return json.loads(raw.decode(encoding))
        except (UnicodeError, json.JSONDecodeError):
            continue
    raise InputError(f"No se pudo leer '{path}' como JSON (UTF-8 o UTF-16).")


def _unwrap(data: Any) -> List[Any]:
    """Acepta lista directa, o un objeto con clave 'value' (Microsoft Graph)."""
    if isinstance(data, dict) and isinstance(data.get("value"), list):
        return data["value"]
    return as_list(data)


def load_inputs(directory: Path) -> Tuple[Dict[str, List[Any]], List[str]]:
    if not directory.is_dir():
        raise InputError(f"El directorio de entrada no existe: {directory}")
    data: Dict[str, List[Any]] = {}
    skipped: List[str] = []
    for key, filename in INPUT_FILES.items():
        path = directory / filename
        if path.is_file():
            data[key] = _unwrap(_read_json(path))
        else:
            data[key] = []
            skipped.append(filename)
    if len(skipped) == len(INPUT_FILES):
        raise InputError(
            f"No se encontro ningun archivo esperado en '{directory}': "
            + ", ".join(INPUT_FILES.values())
        )
    return data, skipped
