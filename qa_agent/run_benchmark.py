#!/usr/bin/env python3
"""
================================================================================
 CLI DEL BANCO DE PRUEBAS DE QA Y VALIDACIÓN DE CONTROLES (L1-L5)
================================================================================
 Uso:
   python3 run_benchmark.py [--url http://localhost:8080]
                            [--c2-url http://127.0.0.1:8888]
                            [--level 1 2 3 4 5]
                            [--case TC-L1-UNAUTH-USERS-API]
                            [--json reports/benchmark.json]
                            [--html reports/benchmark.html]
                            [--oast-wait 4] [--oast-interval 0.5]
                            [--quiet] [--exit-zero]

 Códigos de salida (para CI):
   0  todos los controles evaluados resultaron efectivos
   1  hay al menos un control fallido (defecto de QA)
   2  sin defectos, pero hubo errores de ejecución, de catálogo o de uso
      (casos no evaluados: el resultado no es concluyente)
 Con --exit-zero siempre devuelve 0 (corridas exploratorias).
================================================================================
"""

import os
import sys
import argparse

# Asegurar que el paquete qa_agent sea importable desde cualquier directorio
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(SCRIPT_DIR)
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from qa_agent.benchmarks.evaluator import BenchmarkRunner, format_rate

EXIT_OK = 0
EXIT_DEFECTS = 1
EXIT_INCONCLUSIVE = 2


def configure_console() -> None:
    """
    Evita que el reporte se corte con UnicodeEncodeError en consolas que no
    son UTF-8 (p. ej. cp1252 en Windows): los caracteres que no se pueden
    representar se reemplazan en lugar de abortar la corrida.
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(errors="replace")
        except (ValueError, OSError):
            pass


def exit_code_for(summary, exit_zero: bool = False) -> int:
    """Traduce el resumen a código de salida para CI."""
    if exit_zero:
        return EXIT_OK
    if summary.failed_controls > 0:
        return EXIT_DEFECTS
    if summary.error_cases > 0 or summary.catalog_errors:
        return EXIT_INCONCLUSIVE
    return EXIT_OK


def parse_args():
    parser = argparse.ArgumentParser(
        description="Banco de Pruebas de QA y Validación de Controles Defensivos (L1-L5)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--url",
        default="http://localhost:8080",
        help="URL base del servidor víctima (por defecto: http://localhost:8080)",
    )
    parser.add_argument(
        "--c2-url",
        default="http://127.0.0.1:8888",
        help="URL del receptor local de telemetría (por defecto: http://127.0.0.1:8888)",
    )
    parser.add_argument(
        "--callback-url",
        default=None,
        help=(
            "URL del receptor vista desde el servidor evaluado, para la plantilla "
            "{callback_url} (por defecto: igual a --c2-url; con docker-compose: "
            "http://10.10.10.100:8888)"
        ),
    )
    parser.add_argument(
        "--catalog",
        default=None,
        help="Directorio del catálogo de casos JSON (por defecto: qa_agent/benchmarks/catalog)",
    )
    parser.add_argument(
        "--level",
        type=int,
        nargs="+",
        choices=[1, 2, 3, 4, 5],
        help="Filtrar por niveles de validación específicos (ej: --level 1 2)",
    )
    parser.add_argument(
        "--case",
        action="append",
        dest="cases",
        help="Filtrar por identificador de caso específico (repetible, ej: --case TC-L1-UNAUTH-USERS-API)",
    )
    parser.add_argument(
        "--json",
        default=None,
        help="Ruta donde guardar el informe de benchmark en JSON",
    )
    parser.add_argument(
        "--html",
        default=None,
        help="Ruta donde guardar el informe visual de benchmark en HTML (vía constructor M5)",
    )
    parser.add_argument(
        "--oast-wait",
        type=float,
        default=4.0,
        help=(
            "Segundos que se espera el callback OAST en el receptor (por defecto: 4). "
            "Debe superar el tiempo de corte del comando de la sonda (curl -m 2 en L4)"
        ),
    )
    parser.add_argument(
        "--oast-interval",
        type=float,
        default=0.5,
        help="Segundos entre consultas al receptor durante la espera OAST (por defecto: 0.5)",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Modo silencioso: no imprime detalles extensos por consola",
    )
    parser.add_argument(
        "--exit-zero",
        action="store_true",
        help="Devolver siempre código 0 aunque haya defectos o errores",
    )
    args = parser.parse_args()
    if args.oast_wait < 0:
        parser.error("--oast-wait no puede ser negativo")
    if args.oast_interval <= 0:
        parser.error("--oast-interval debe ser mayor que 0")
    return args


def main():
    configure_console()
    args = parse_args()

    runner = BenchmarkRunner(
        base_url=args.url,
        receiver_url=args.c2_url,
        catalog_dir=args.catalog,
        callback_url=args.callback_url,
        oast_wait=args.oast_wait,
        oast_interval=args.oast_interval,
    )

    if not runner.cases:
        print(f"[!] Error: No se encontraron casos válidos en '{runner.catalog_dir}'.", file=sys.stderr)
        return EXIT_INCONCLUSIVE

    if args.cases:
        known_ids = {c.id for c in runner.cases}
        unknown = [cid for cid in args.cases if cid not in known_ids]
        if unknown:
            print(
                f"[!] Error: casos inexistentes en el catálogo: {', '.join(unknown)}",
                file=sys.stderr,
            )
            return EXIT_INCONCLUSIVE

    if not args.quiet:
        print(f"[*] Iniciando evaluación de {len(runner.cases)} casos de prueba declarativos...")

    summary = runner.run(levels=args.level, case_ids=args.cases)

    if not args.quiet:
        runner.print_console_summary(summary)
    else:
        print(
            f"Casos: {summary.total_cases} | "
            f"Efectivos: {summary.effective_controls} | "
            f"Fallidos: {summary.failed_controls} | "
            f"Errores: {summary.error_cases} | "
            f"Conformidad: {format_rate(summary.compliance_rate)}"
        )
        if summary.catalog_errors:
            print(f"[!] Errores de catálogo: {len(summary.catalog_errors)}", file=sys.stderr)

    # Exportación JSON
    if args.json:
        out_dir = os.path.dirname(os.path.abspath(args.json))
        os.makedirs(out_dir, exist_ok=True)
        summary.export_json(args.json)
        print(f"[+] Reporte JSON guardado en: {args.json}")

    # Exportación HTML vía AuditReport de Módulo 5
    if args.html:
        out_dir = os.path.dirname(os.path.abspath(args.html))
        os.makedirs(out_dir, exist_ok=True)
        audit_rep = runner.to_audit_report(summary)
        audit_rep.export_html(args.html)
        print(f"[+] Reporte visual HTML guardado en: {args.html}")

    return exit_code_for(summary, exit_zero=args.exit_zero)


if __name__ == "__main__":
    sys.exit(main())
