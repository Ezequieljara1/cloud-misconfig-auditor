from __future__ import annotations

from typing import Any, List, Tuple


def get(d: Any, *keys: str, default: Any = None) -> Any:
    """Devuelve la primera clave presente en el recurso o en su 'properties'.

    Acepta tanto la salida de `az ... list` (campos al nivel raiz) como
    el formato ARM (campos dentro de 'properties').
    """
    if not isinstance(d, dict):
        return default
    props = d.get("properties") if isinstance(d.get("properties"), dict) else {}
    for key in keys:
        if d.get(key) is not None:
            return d[key]
        if props.get(key) is not None:
            return props[key]
    return default


def as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def parse_port_range(text: str) -> Tuple[int, int]:
    text = str(text).strip()
    if text == "*":
        return (0, 65535)
    if "-" in text:
        low, high = text.split("-", 1)
        return (int(low), int(high))
    port = int(text)
    return (port, port)


def covers(ranges: List[Tuple[int, int]], port: int) -> bool:
    return any(low <= port <= high for low, high in ranges)
