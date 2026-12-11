"""
================================================================================
 MÓDULO 5C: ORQUESTADOR DE AUDITORÍA (SecurityAuditor)
================================================================================
 Une los módulos 1-4 en un único flujo de auditoría coordinado:
   1. Diagnostica el entorno local (M4)
   2. Ejecuta los escenarios HTTP contra el objetivo (M1 + M2 + M3)
   3. Ejecuta los escenarios de entorno (M4)
   4. Consolida los hallazgos y genera el reporte (M5B: JSON + HTML)

 El orquestador es el punto de entrada de alto nivel del agente de QA.
================================================================================
"""

import os
from typing import Any, Dict, List, Optional

# Módulo 1
from qa_agent.core.http_client import SecurityQAClient
# Módulo 3
from qa_agent.parsers.html_parser import HTMLResponseParser
from qa_agent.parsers.json_parser import JSONResponseParser
from qa_agent.parsers.leak_detector import LeakDetector
# Módulo 4
from qa_agent.environment.system_info import SystemInspector
from qa_agent.environment.tool_checker import ToolChecker
from qa_agent.environment.privilege_checker import PrivilegeChecker
# Módulo 5
from qa_agent.orchestrator.scenarios import HttpSecurityScenarios, EnvironmentScenarios, ScenarioResult
from qa_agent.orchestrator.report_builder import AuditReport


class SecurityAuditor:
    """
    Orquestador de alto nivel que ejecuta el flujo completo de auditoría de QA/seguridad
    sobre el laboratorio local y produce un reporte consolidado.
    """

    def __init__(self, base_url: str = "http://localhost:8080",
                 sensitive_paths: Optional[List[str]] = None,
                 query_tool_versions: bool = True,
                 verbose: bool = True):
        self.base_url = base_url
        self.verbose = verbose
        self.query_tool_versions = query_tool_versions

        # Rutas sensibles por defecto del laboratorio (relativas a la raíz del proyecto).
        if sensitive_paths is None:
            project_root = os.path.abspath(
                os.path.join(os.path.dirname(__file__), "..", "..")
            )
            sensitive_paths = [
                os.path.join(project_root, "victim_server", "users.db"),
                os.path.join(project_root, "victim_server", "publish", "web.config"),
            ]
        self.sensitive_paths = sensitive_paths

        # Instanciar colaboradores de cada módulo.
        self.client = SecurityQAClient(base_url=base_url)
        self.inspector = SystemInspector()
        self.tool_checker = ToolChecker(query_versions=query_tool_versions)
        self.priv_checker = PrivilegeChecker()

    def _log(self, message: str):
        if self.verbose:
            print(message)

    # ------------------------------------------------------------------ #
    #  Fases de la auditoría
    # ------------------------------------------------------------------ #
    def diagnose_environment(self) -> Dict[str, Any]:
        """Fase 1: Diagnóstico del entorno local (M4)."""
        self._log("[*] Fase 1/4: Diagnóstico del entorno local...")
        return self.inspector.full_report()

    def inventory_tools(self) -> Dict[str, Any]:
        """Inventario de herramientas disponibles (M4)."""
        return self.tool_checker.summary()

    def run_http_scenarios(self) -> List[ScenarioResult]:
        """Fase 2: Escenarios HTTP contra el objetivo (M1 + M3)."""
        self._log("[*] Fase 2/4: Ejecutando escenarios de auditoría HTTP...")
        http_scenarios = HttpSecurityScenarios(
            client=self.client,
            html_parser_cls=HTMLResponseParser,
            json_parser_cls=JSONResponseParser,
            leak_detector_cls=LeakDetector,
        )
        return http_scenarios.run_all()

    def run_environment_scenarios(self) -> List[ScenarioResult]:
        """Fase 3: Escenarios de postura del entorno (M4)."""
        self._log("[*] Fase 3/4: Ejecutando escenarios de entorno/permisos...")
        env_scenarios = EnvironmentScenarios(
            system_inspector=self.inspector,
            privilege_checker=self.priv_checker,
            sensitive_paths=self.sensitive_paths,
        )
        return env_scenarios.run_all()

    def run(self, json_path: Optional[str] = None,
            html_path: Optional[str] = None) -> AuditReport:
        """
        Ejecuta el flujo completo de auditoría y arma el reporte consolidado.
        Si se indican rutas, exporta el reporte a JSON y/o HTML.
        """
        environment = self.diagnose_environment()
        tools = self.inventory_tools()

        scenario_results: List[ScenarioResult] = []
        scenario_results.extend(self.run_http_scenarios())
        scenario_results.extend(self.run_environment_scenarios())

        self._log("[*] Fase 4/4: Consolidando hallazgos y generando reporte...")
        report = AuditReport(
            target=self.base_url,
            scenario_results=scenario_results,
            environment=environment,
            tools=tools,
        )

        if json_path:
            report.export_json(json_path)
            self._log(f"[+] Reporte JSON exportado: {json_path}")
        if html_path:
            report.export_html(html_path)
            self._log(f"[+] Reporte HTML exportado: {html_path}")

        return report

    # ------------------------------------------------------------------ #
    #  Resumen por consola
    # ------------------------------------------------------------------ #
    def print_summary(self, report: AuditReport):
        """Imprime en consola un resumen ejecutivo legible."""
        summary = report.executive_summary()
        print("\n" + "=" * 70)
        print(" RESUMEN EJECUTIVO DE LA AUDITORÍA")
        print("=" * 70)
        print(f" Objetivo:               {summary['target']}")
        print(f" Escenarios ejecutados:  {summary['scenarios_run']}")
        print(f" Hallazgos totales:      {summary['total_findings']}")
        print(f" Vulnerabilidades:       {summary['total_vulnerabilities']}")
        print(f" Puntaje de riesgo:      {summary['risk_score']}")
        print("-" * 70)
        print(" Vulnerabilidades por severidad:")
        for sev, count in summary["vulnerabilities_by_severity"].items():
            if count > 0:
                print(f"   - {sev:<10}: {count}")
        print("=" * 70)
