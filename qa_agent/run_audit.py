#!/usr/bin/env python3
"""
================================================================================
 CLI DEL AGENTE DE QA — EJECUTOR DE AUDITORÍA CONSOLIDADA (Módulo 5)
================================================================================
 Ejecuta el flujo completo de auditoría (módulos 1-4) y genera un reporte
 consolidado en JSON y/o HTML.

 Uso:
   python3 qa_agent/run_audit.py --url http://localhost:8080 \
       --json reports/audit.json --html reports/audit.html

   python3 qa_agent/run_audit.py            # objetivo y rutas por defecto
================================================================================
"""

import os
import sys
import argparse

# Permitir importar el paquete qa_agent cuando se ejecuta como script.
CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.abspath(os.path.join(CURRENT_DIR, ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from qa_agent.orchestrator.auditor import SecurityAuditor


def main():
    parser = argparse.ArgumentParser(
        description="Agente de QA — auditoría consolidada del laboratorio local (uso educativo)."
    )
    parser.add_argument("--url", default="http://localhost:8080",
                        help="URL base del objetivo (por defecto: http://localhost:8080)")
    parser.add_argument("--json", dest="json_path", default=None,
                        help="Ruta de salida para el reporte JSON")
    parser.add_argument("--html", dest="html_path", default=None,
                        help="Ruta de salida para el reporte HTML")
    parser.add_argument("--path", dest="sensitive_paths", action="append", default=None,
                        help="Ruta sensible adicional a auditar (puede repetirse)")
    parser.add_argument("--no-versions", action="store_true",
                        help="No consultar versiones de las herramientas (más rápido)")
    parser.add_argument("--quiet", action="store_true",
                        help="Suprimir el log de fases")
    args = parser.parse_args()

    # Si no se indican rutas de salida, usar un directorio reports/ por defecto.
    if not args.json_path and not args.html_path:
        reports_dir = os.path.join(PROJECT_ROOT, "reports")
        os.makedirs(reports_dir, exist_ok=True)
        args.json_path = os.path.join(reports_dir, "audit_report.json")
        args.html_path = os.path.join(reports_dir, "audit_report.html")
    else:
        for p in (args.json_path, args.html_path):
            if p:
                os.makedirs(os.path.dirname(os.path.abspath(p)), exist_ok=True)

    auditor = SecurityAuditor(
        base_url=args.url,
        sensitive_paths=args.sensitive_paths,
        query_tool_versions=not args.no_versions,
        verbose=not args.quiet,
    )

    report = auditor.run(json_path=args.json_path, html_path=args.html_path)
    auditor.print_summary(report)

    if args.json_path:
        print(f"\n[+] JSON: {args.json_path}")
    if args.html_path:
        print(f"[+] HTML: {args.html_path}")


if __name__ == "__main__":
    main()
