from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__
from .loader import InputError, load_inputs
from .models import SEVERITY_ORDER, severity_at_least
from .report import sort_findings, summary, write_csv, write_html, write_json
from .rules import run_all

WRITERS = {"csv": write_csv, "json": write_json, "html": write_html}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cloud-auditor",
        description="Audita exportaciones JSON de Azure y reporta malas configuraciones (solo lectura, offline).",
    )
    p.add_argument("--input", "-i", required=True, help="Directorio con los JSON exportados")
    p.add_argument("--output", "-o", default="reports", help="Directorio de reportes (default: reports)")
    p.add_argument("--format", "-f", nargs="+", choices=sorted(WRITERS), default=sorted(WRITERS),
                   help="Formatos de reporte (default: todos)")
    p.add_argument("--fail-on", type=str.upper, choices=[s for s in SEVERITY_ORDER if s != "INFO"],
                   help="Devuelve codigo 1 si hay hallazgos de esta severidad o mayor (util en CI)")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        data, skipped = load_inputs(Path(args.input))
    except InputError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    findings = sort_findings(run_all(data))
    counts = summary(findings)

    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=True)
    for fmt in args.format:
        WRITERS[fmt](findings, out / f"report.{fmt}")

    print(f"Hallazgos: {len(findings)}")
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        if counts.get(sev):
            print(f"  {sev:<9} {counts[sev]}")
    if skipped:
        print("Archivos no encontrados (omitidos): " + ", ".join(skipped))
    print(f"Reportes en: {out.resolve()}")

    if args.fail_on and any(severity_at_least(f.severity, args.fail_on) for f in findings):
        return 1
    return 0
