"""
================================================================================
 PRUEBAS UNITARIAS E INTEGRACIÓN: MÓDULO 5 (ORQUESTADOR Y REPORTE)
================================================================================
 Valida:
 - Escenarios HTTP y de entorno (estructura de Finding/ScenarioResult)
 - Constructor de reportes (conteos por severidad, risk_score, export JSON/HTML)
 - Orquestador SecurityAuditor end-to-end contra el laboratorio local
================================================================================
"""

import sys
import os
import json
import tempfile
import unittest

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.abspath(os.path.join(CURRENT_DIR, "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from qa_agent.orchestrator.scenarios import Finding, ScenarioResult, EnvironmentScenarios
from qa_agent.orchestrator.report_builder import AuditReport
from qa_agent.orchestrator.auditor import SecurityAuditor
from qa_agent.environment.system_info import SystemInspector
from qa_agent.environment.privilege_checker import PrivilegeChecker


def _is_server_up(url="http://localhost:8080/Login.aspx") -> bool:
    try:
        import requests
        return requests.get(url, timeout=3).status_code == 200
    except Exception:
        return False


SERVER_UP = _is_server_up()


class TestFindingAndReport(unittest.TestCase):
    """Pruebas de estructura de datos y del constructor de reportes."""

    def _sample_results(self):
        s1 = ScenarioResult("S1", "Escenario de prueba 1")
        s1.add(Finding(
            check_id="T-01", title="Hallazgo crítico", severity="CRÍTICO",
            category="TEST", status="VULNERABLE", description="desc crítica",
        ))
        s1.add(Finding(
            check_id="T-02", title="Hallazgo medio", severity="MEDIO",
            category="TEST", status="VULNERABLE", description="desc media",
        ))
        s2 = ScenarioResult("S2", "Escenario de prueba 2")
        s2.add(Finding(
            check_id="T-03", title="Todo bien", severity="INFO",
            category="TEST", status="OK", description="sin problemas",
        ))
        return [s1, s2]

    def test_severity_and_vulnerability_counts(self):
        report = AuditReport("http://test", self._sample_results())
        vuln = report.vulnerability_counts()
        self.assertEqual(vuln["CRÍTICO"], 1)
        self.assertEqual(vuln["MEDIO"], 1)
        self.assertEqual(vuln["INFO"], 0)  # El INFO tiene estado OK, no VULNERABLE

        all_counts = report.severity_counts()
        self.assertEqual(all_counts["INFO"], 1)

    def test_risk_score(self):
        report = AuditReport("http://test", self._sample_results())
        # CRÍTICO(40) + MEDIO(10) = 50
        self.assertEqual(report.risk_score(), 50)

    def test_findings_sorted_by_severity(self):
        report = AuditReport("http://test", self._sample_results())
        findings = report.all_findings()
        self.assertEqual(findings[0]["severity"], "CRÍTICO")
        self.assertEqual(findings[-1]["severity"], "INFO")

    def test_export_json(self):
        report = AuditReport("http://test", self._sample_results())
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "report.json")
            report.export_json(out)
            self.assertTrue(os.path.isfile(out))
            with open(out, encoding="utf-8") as fh:
                data = json.load(fh)
            self.assertIn("executive_summary", data)
            self.assertIn("findings", data)
            self.assertEqual(data["executive_summary"]["total_vulnerabilities"], 2)

    def test_export_html(self):
        report = AuditReport("http://test", self._sample_results(),
                             environment={"os": {"system": "Linux", "machine": "x86_64"},
                                          "python": {"version": "3.11"},
                                          "service_account": {"username": "ubuntu", "is_root": False}},
                             tools={"available": ["curl"], "missing": ["dotnet"]})
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "report.html")
            report.export_html(out)
            self.assertTrue(os.path.isfile(out))
            with open(out, encoding="utf-8") as fh:
                content = fh.read()
            self.assertIn("Informe de Auditoría", content)
            self.assertIn("Hallazgo crítico", content)
            self.assertIn("<!DOCTYPE html>", content)


class TestEnvironmentScenarios(unittest.TestCase):
    """Pruebas de los escenarios de entorno (no requieren servidor)."""

    def test_file_permission_scenario_detects_insecure_db(self):
        # Crear un archivo .db world-readable para forzar un hallazgo.
        with tempfile.NamedTemporaryFile(delete=False, suffix=".db") as tf:
            db_path = tf.name
        try:
            if os.name != "nt":
                os.chmod(db_path, 0o644)
            env = EnvironmentScenarios(
                system_inspector=SystemInspector(),
                privilege_checker=PrivilegeChecker(),
                sensitive_paths=[db_path],
            )
            result = env.check_file_permissions()
            self.assertIsNone(result.error)
            if os.name != "nt":
                statuses = [f.status for f in result.findings]
                self.assertIn("VULNERABLE", statuses)
        finally:
            os.unlink(db_path)

    def test_least_privilege_scenario_runs(self):
        env = EnvironmentScenarios(
            system_inspector=SystemInspector(),
            privilege_checker=PrivilegeChecker(),
            sensitive_paths=[],
        )
        result = env.check_least_privilege()
        self.assertIsNone(result.error)
        self.assertEqual(len(result.findings), 1)


@unittest.skipUnless(SERVER_UP, "El servidor del laboratorio (8080) no está activo")
class TestAuditorEndToEnd(unittest.TestCase):
    """Pruebas de integración del orquestador completo contra el laboratorio."""

    def test_full_audit_run(self):
        auditor = SecurityAuditor(base_url="http://localhost:8080", verbose=False)
        with tempfile.TemporaryDirectory() as tmp:
            json_out = os.path.join(tmp, "audit.json")
            html_out = os.path.join(tmp, "audit.html")
            report = auditor.run(json_path=json_out, html_path=html_out)

            self.assertTrue(os.path.isfile(json_out))
            self.assertTrue(os.path.isfile(html_out))

            summary = report.executive_summary()
            # Deben haberse ejecutado los 8 escenarios (5 HTTP + 3 entorno).
            self.assertEqual(summary["scenarios_run"], 8)
            self.assertGreater(summary["total_findings"], 0)
            # El laboratorio es vulnerable a propósito: debe haber al menos 1 hallazgo VULNERABLE.
            self.assertGreater(summary["total_vulnerabilities"], 0)

    def test_api_exposure_control_effective(self):
        auditor = SecurityAuditor(base_url="http://localhost:8080", verbose=False)
        results = auditor.run_http_scenarios()
        api_scenario = next((r for r in results if r.scenario_id == "AUTH-APIEXP"), None)
        self.assertIsNotNone(api_scenario)
        # Tras el endurecimiento L1 (CWE-306), /api/users exige sesion autenticada
        # y no divulga contraseñas: el escenario ya no debe marcar VULNERABLE.
        statuses = [f.status for f in api_scenario.findings]
        self.assertNotIn("VULNERABLE", statuses)


if __name__ == "__main__":
    unittest.main()
