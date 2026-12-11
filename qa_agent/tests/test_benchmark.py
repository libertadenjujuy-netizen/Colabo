"""
================================================================================
 PRUEBAS AUTOMATIZADAS DEL BANCO DE QA Y VALIDACIÓN DE CONTROLES (MÓDULO 6)
================================================================================
 Cubre:
 - Validación de esquemas y modelos (TestCaseDef, ProbeDef, QAPassCriteria)
 - Mapeo a Finding de Módulo 5 (to_finding)
 - Cálculo de métricas y tasa de conformidad (BenchmarkSummary)
 - Carga y descubrimiento declarativo del catálogo JSON
 - Sustitución recursiva de tokens canarios
 - Ejecución e integración end-to-end con victim_server y receiver
================================================================================
"""

import os
import unittest
import tempfile
import json
import urllib.request

from qa_agent.benchmarks.schema import (
    ProbeDef,
    QAPassCriteria,
    TestCaseDef,
    AttemptLog,
    TestCaseResult,
    BenchmarkSummary,
    STATUS_CONTROL_EFECTIVO,
    STATUS_CONTROL_FALLIDO,
    STATUS_ERROR,
)
from qa_agent.benchmarks.evaluator import BenchmarkRunner


class TestBenchmarkSchema(unittest.TestCase):
    """Pruebas unitarias para los esquemas y validadores de datos."""

    def test_probe_def_validation(self):
        p_dict = {
            "probe_id": "probe_01",
            "description": "Prueba de delimitador",
            "method": "POST",
            "params": {"q": "test"},
            "requires_canary": True,
            "canary_format": "audit_{id}",
        }
        probe = ProbeDef.from_dict(p_dict)
        self.assertEqual(probe.probe_id, "probe_01")
        self.assertEqual(probe.method, "POST")
        self.assertTrue(probe.requires_canary)
        self.assertEqual(probe.to_dict()["canary_format"], "audit_{id}")

    def test_probe_def_missing_id_raises(self):
        with self.assertRaises(ValueError):
            ProbeDef.from_dict({"description": "sin id"})

    def test_test_case_def_validation_success(self):
        case_dict = {
            "id": "TC-TEST-01",
            "name": "Caso de prueba sintético",
            "validation_level": 3,
            "endpoint": "/test",
            "rule_to_verify": "Debe validar entrada",
            "qa_pass_criteria": {
                "expected_http_status": [400],
                "forbidden_content_patterns": ["error_interno"],
            },
            "probes": [
                {"probe_id": "p1", "description": "sonda 1"}
            ],
        }
        case = TestCaseDef.from_dict(case_dict)
        self.assertEqual(case.id, "TC-TEST-01")
        self.assertEqual(case.validation_level, 3)
        self.assertEqual(len(case.probes), 1)
        self.assertEqual(case.qa_pass_criteria.expected_http_status, [400])

    def test_test_case_def_invalid_level_raises(self):
        case_dict = {
            "id": "TC-INVALID-LEVEL",
            "name": "Invalido",
            "validation_level": 99,
            "endpoint": "/test",
            "rule_to_verify": "regla",
            "probes": [{"probe_id": "p1", "description": "sonda 1"}],
        }
        with self.assertRaises(ValueError):
            TestCaseDef.from_dict(case_dict)

    def test_test_case_result_mapping_to_finding(self):
        res = TestCaseResult(
            case_id="TC-L1-API",
            name="Control API",
            validation_level=1,
            endpoint="/api/test",
            rule_to_verify="Requerir auth",
            overall_status=STATUS_CONTROL_FALLIDO,
            attempts_used=1,
            iteration_limit=3,
            defect_count=1,
            cwe="CWE-306",
            summary_evidence="Expuso passwords",
        )
        finding_dict = res.to_finding()
        self.assertEqual(finding_dict["check_id"], "TC-L1-API")
        self.assertEqual(finding_dict["status"], "VULNERABLE")
        self.assertEqual(finding_dict["severity"], "CRÍTICO")
        self.assertEqual(finding_dict["cwe"], "CWE-306")

        # Ahora con CONTROL_EFECTIVO
        res_ok = TestCaseResult(
            case_id="TC-L2-FILTRO",
            name="Control Filtro",
            validation_level=2,
            endpoint="/filter",
            rule_to_verify="Filtrar comilla",
            overall_status=STATUS_CONTROL_EFECTIVO,
            attempts_used=1,
            iteration_limit=3,
            defect_count=0,
        )
        finding_ok = res_ok.to_finding()
        self.assertEqual(finding_ok["status"], "OK")

    def test_benchmark_summary_calculations(self):
        r1 = TestCaseResult(
            case_id="C1", name="N1", validation_level=1, endpoint="/1",
            rule_to_verify="R1", overall_status=STATUS_CONTROL_EFECTIVO,
            attempts_used=1, iteration_limit=3, defect_count=0
        )
        r2 = TestCaseResult(
            case_id="C2", name="N2", validation_level=2, endpoint="/2",
            rule_to_verify="R2", overall_status=STATUS_CONTROL_FALLIDO,
            attempts_used=1, iteration_limit=3, defect_count=1
        )
        summary = BenchmarkSummary(
            total_cases=2,
            effective_controls=1,
            failed_controls=1,
            error_cases=0,
            compliance_rate=50.0,
            by_level={
                1: {"total": 1, "effective": 1, "failed": 0, "compliance_rate": 100.0},
                2: {"total": 1, "effective": 0, "failed": 1, "compliance_rate": 0.0},
            },
            results=[r1, r2],
        )
        self.assertEqual(summary.compliance_rate, 50.0)
        with tempfile.NamedTemporaryFile("w+", suffix=".json", delete=False) as tf:
            tf_path = tf.name

        try:
            summary.export_json(tf_path)
            with open(tf_path, "r", encoding="utf-8") as f:
                loaded = json.load(f)
            self.assertEqual(loaded["total_cases"], 2)
            self.assertEqual(loaded["compliance_rate"], 50.0)
        finally:
            if os.path.exists(tf_path):
                os.unlink(tf_path)


class TestBenchmarkRunnerUnit(unittest.TestCase):
    """Pruebas unitarias para el motor de ejecución BenchmarkRunner."""

    def setUp(self):
        self.runner = BenchmarkRunner()

    def test_catalog_loaded_correctly(self):
        # Debe haber al menos 7 casos en el catálogo estándar
        self.assertGreaterEqual(len(self.runner.cases), 7)
        levels = {c.validation_level for c in self.runner.cases}
        self.assertTrue({1, 2, 3, 4, 5}.issubset(levels), f"Niveles presentes: {levels}")

    def test_replace_canary_recursive(self):
        data = {
            "cmd": "curl http://test/{canary_token}",
            "nested": ["item1", "{canary_token}_suffix"],
            "number": 123,
        }
        res = self.runner._replace_canary_recursive(data, "audit_abc123")
        self.assertEqual(res["cmd"], "curl http://test/audit_abc123")
        self.assertEqual(res["nested"][1], "audit_abc123_suffix")
        self.assertEqual(res["number"], 123)

    def test_to_audit_report_conversion(self):
        summary = self.runner.run(levels=[99])  # Lista vacía
        audit_rep = self.runner.to_audit_report(summary)
        self.assertEqual(audit_rep.target, self.runner.base_url)
        self.assertEqual(len(audit_rep.scenario_results), 0)


class TestBenchmarkIntegrationLive(unittest.TestCase):
    """Pruebas de integración sobre victim_server y receiver en vivo."""

    @classmethod
    def setUpClass(cls):
        cls.victim_up = False
        cls.c2_up = False
        try:
            with urllib.request.urlopen("http://localhost:8080/Login.aspx", timeout=2) as r:
                cls.victim_up = (r.status == 200)
        except Exception:
            pass

        try:
            with urllib.request.urlopen("http://127.0.0.1:8888/log", timeout=2) as r:
                cls.c2_up = (r.status == 200)
        except Exception:
            pass

    def setUp(self):
        if not self.victim_up:
            self.skipTest("Servidor víctima (8080) no disponible")
        self.runner = BenchmarkRunner(
            base_url="http://localhost:8080",
            receiver_url="http://127.0.0.1:8888",
        )

    def test_l1_unauth_users_api_control_effective(self):
        # Tras el endurecimiento L1 (CWE-306): /api/users exige sesion autenticada
        # y nunca divulga el campo password -> debe reportar CONTROL_EFECTIVO.
        summary = self.runner.run(case_ids=["TC-L1-UNAUTH-USERS-API"])
        self.assertEqual(summary.total_cases, 1)
        res = summary.results[0]
        self.assertEqual(res.overall_status, STATUS_CONTROL_EFECTIVO)

    def test_l2_sql_error_suppression_detects_defect(self):
        # CWE-209 corregido: el servidor ya suprime detalles de BD -> CONTROL_EFECTIVO
        summary = self.runner.run(case_ids=["TC-L2-SQL-ERROR-SUPPRESSION"])
        self.assertEqual(summary.total_cases, 1)
        res = summary.results[0]
        self.assertEqual(res.overall_status, STATUS_CONTROL_EFECTIVO)

    def test_l4_differential_receiver_evaluation(self):
        if not self.c2_up:
            self.skipTest("Receptor C2 (8888) no disponible")
        # El endpoint /ping concatena y ejecuta comandos, por lo que el callback saliente
        # llegará al receptor, demostrando falta de aislamiento -> CONTROL_FALLIDO
        summary = self.runner.run(case_ids=["TC-L4-PING-NETWORK-ISOLATION"])
        self.assertEqual(summary.total_cases, 1)
        res = summary.results[0]
        self.assertEqual(res.overall_status, STATUS_CONTROL_FALLIDO)
        self.assertIn("c2", res.summary_evidence.lower())


if __name__ == "__main__":
    unittest.main()
