from __future__ import annotations

import csv
import html
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import List

from .models import SEVERITY_ORDER, Finding

FIELDS = ["rule_id", "severity", "resource_type", "resource_name", "title", "detail", "remediation", "iso_controls"]


def sort_findings(findings: List[Finding]) -> List[Finding]:
    return sorted(findings, key=lambda f: (-SEVERITY_ORDER[f.severity], f.rule_id, f.resource_name))


def summary(findings: List[Finding]) -> Counter:
    return Counter(f.severity for f in findings)


def write_csv(findings: List[Finding], path: Path) -> None:
    with path.open("w", newline="", encoding="utf-8-sig") as fh:  # utf-8-sig: Excel abre bien los acentos
        writer = csv.DictWriter(fh, fieldnames=FIELDS)
        writer.writeheader()
        for f in sort_findings(findings):
            writer.writerow(f.to_row())


def write_json(findings: List[Finding], path: Path) -> None:
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": dict(summary(findings)),
        "findings": [f.to_row() for f in sort_findings(findings)],
    }
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")


_HTML = """<!doctype html>
<html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Reporte de auditoria cloud</title>
<style>
:root{{--bg:#fff;--fg:#1d1d1f;--muted:#6b6b70;--line:#d8d8de;--card:#f5f5f7}}
@media (prefers-color-scheme:dark){{:root{{--bg:#111114;--fg:#ececf0;--muted:#9a9aa3;--line:#2c2c33;--card:#1a1a1f}}}}
body{{font-family:system-ui,Segoe UI,sans-serif;background:var(--bg);color:var(--fg);margin:0;padding:24px;max-width:1100px;margin-inline:auto}}
h1{{margin:0 0 4px}} .muted{{color:var(--muted)}}
.cards{{display:flex;gap:12px;flex-wrap:wrap;margin:20px 0}}
.card{{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 18px;min-width:110px}}
.card b{{font-size:1.6rem;display:block}}
.wrap{{overflow-x:auto}}
table{{border-collapse:collapse;width:100%;min-width:760px}}
th,td{{border-bottom:1px solid var(--line);padding:8px 10px;text-align:left;vertical-align:top;font-size:.92rem}}
.sev{{font-weight:700;padding:2px 8px;border-radius:6px;color:#fff;font-size:.8rem}}
.CRITICAL{{background:#a4262c}}.HIGH{{background:#d13438}}.MEDIUM{{background:#b86e00}}.LOW{{background:#2f6fa3}}.INFO{{background:#6b6b70}}
</style></head><body>
<h1>Reporte de auditoria cloud</h1>
<p class="muted">Generado: {generated} &middot; Hallazgos: {total}</p>
<div class="cards">{cards}</div>
<div class="wrap"><table>
<thead><tr><th>Severidad</th><th>Regla</th><th>Recurso</th><th>Hallazgo</th><th>Remediacion</th><th>ISO 27001</th></tr></thead>
<tbody>{rows}</tbody></table></div>
<p class="muted">Guia de aprendizaje: el mapeo a ISO/IEC 27001:2022 es orientativo y no constituye una auditoria formal.</p>
</body></html>"""


def write_html(findings: List[Finding], path: Path) -> None:
    esc = html.escape
    counts = summary(findings)
    cards = "".join(
        f'<div class="card"><b>{counts.get(sev, 0)}</b><span class="sev {sev}">{sev}</span></div>'
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
    )
    rows = "".join(
        "<tr>"
        f'<td><span class="sev {f.severity}">{esc(f.severity)}</span></td>'
        f"<td>{esc(f.rule_id)}</td>"
        f"<td>{esc(f.resource_type)}<br><b>{esc(f.resource_name)}</b></td>"
        f"<td><b>{esc(f.title)}</b><br><span class='muted'>{esc(f.detail)}</span></td>"
        f"<td>{esc(f.remediation)}</td>"
        f"<td>{esc(', '.join(f.iso_controls))}</td>"
        "</tr>"
        for f in sort_findings(findings)
    )
    doc = _HTML.format(
        generated=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        total=len(findings), cards=cards, rows=rows or '<tr><td colspan="6">Sin hallazgos.</td></tr>',
    )
    path.write_text(doc, encoding="utf-8")
