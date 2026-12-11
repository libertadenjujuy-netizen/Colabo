"""
================================================================================
 PRUEBAS UNITARIAS: MÓDULO 4 (DIAGNÓSTICO DEL ENTORNO LOCAL)
================================================================================
 Valida:
 - SystemInspector (SO, Python, usuario del servicio, enmascaramiento de secretos)
 - ToolChecker (localización de binarios y consulta segura de versiones)
 - PrivilegeChecker (accesos efectivos y detección de permisos inseguros)
================================================================================
"""

import sys
import os
import stat
import tempfile
import unittest

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.abspath(os.path.join(CURRENT_DIR, "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from qa_agent.environment.system_info import SystemInspector
from qa_agent.environment.tool_checker import ToolChecker
from qa_agent.environment.privilege_checker import PrivilegeChecker


class TestSystemInspector(unittest.TestCase):

    def setUp(self):
        self.inspector = SystemInspector()

    def test_os_info(self):
        info = self.inspector.os_info()
        self.assertIn("system", info)
        self.assertIn("machine", info)
        self.assertIsInstance(info["is_posix"], bool)

    def test_python_info(self):
        info = self.inspector.python_info()
        self.assertTrue(info["version"])
        self.assertEqual(info["executable"], sys.executable)

    def test_service_account(self):
        info = self.inspector.service_account_info()
        self.assertIn("username", info)
        self.assertEqual(info["pid"], os.getpid())
        self.assertIn("is_root", info)

    def test_sensitive_env_masking(self):
        # Inyectar una variable sensible temporal y verificar que no se expone.
        os.environ["FAKE_API_SECRET"] = "super-secret-value-123"
        try:
            flagged = self.inspector.list_sensitive_env_keys()
            self.assertIn("FAKE_API_SECRET", flagged)
            # El valor nunca debe aparecer en el reporte completo.
            report = self.inspector.full_report()
            self.assertNotIn("super-secret-value-123", str(report))
        finally:
            del os.environ["FAKE_API_SECRET"]

    def test_full_report_structure(self):
        report = self.inspector.full_report()
        for key in ["os", "python", "service_account", "network", "resources"]:
            self.assertIn(key, report)


class TestToolChecker(unittest.TestCase):

    def setUp(self):
        self.checker = ToolChecker(query_versions=True)

    def test_python3_is_available(self):
        # python3 debe existir dado que ejecutamos estas pruebas con él.
        report = self.checker.check("python3")
        self.assertTrue(report.available)
        self.assertIsNotNone(report.path)

    def test_nonexistent_tool(self):
        report = self.checker.check("herramienta_que_no_existe_xyz")
        self.assertFalse(report.available)
        self.assertIsNone(report.path)

    def test_summary_structure(self):
        summary = self.checker.summary()
        self.assertIn("available", summary)
        self.assertIn("missing", summary)
        self.assertEqual(
            summary["total_checked"],
            summary["available_count"] + summary["missing_count"]
        )


class TestPrivilegeChecker(unittest.TestCase):

    def setUp(self):
        self.checker = PrivilegeChecker()

    def test_process_privileges(self):
        info = self.checker.process_privileges()
        self.assertIn("privilege_level", info)

    def test_effective_access_on_tempfile(self):
        with tempfile.NamedTemporaryFile(delete=False) as tf:
            tmp_path = tf.name
        try:
            access = self.checker.effective_access(tmp_path)
            self.assertTrue(access["exists"])
            self.assertTrue(access["can_read"])
            self.assertTrue(access["is_file"])
        finally:
            os.unlink(tmp_path)

    @unittest.skipIf(os.name == "nt", "Análisis de bits POSIX no aplica en Windows")
    def test_detect_world_writable(self):
        with tempfile.NamedTemporaryFile(delete=False, suffix=".db") as tf:
            tmp_path = tf.name
        try:
            # Hacer el archivo world-writable y world-readable (inseguro a propósito).
            os.chmod(tmp_path, 0o666)
            findings = self.checker.analyze_path(tmp_path)
            categories = [f.severity for f in findings]
            issues = [f.issue for f in findings]
            # Debe detectar world-writable (CRÍTICO) y world-readable en archivo .db (ALTO).
            self.assertIn("CRÍTICO", categories)
            self.assertTrue(any("world-writable" in i for i in issues))
        finally:
            os.unlink(tmp_path)

    def test_audit_paths_structure(self):
        with tempfile.NamedTemporaryFile(delete=False) as tf:
            tmp_path = tf.name
        try:
            result = self.checker.audit_paths([tmp_path, "/ruta/inexistente/xyz"])
            self.assertIn("process_privileges", result)
            self.assertIn("access_map", result)
            self.assertIn("permission_findings", result)
            self.assertIn(tmp_path, result["access_map"])
        finally:
            os.unlink(tmp_path)


if __name__ == "__main__":
    unittest.main()
