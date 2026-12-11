"""
================================================================================
 PRUEBAS UNITARIAS Y DE INTEGRACIÓN: MÓDULO 3 (PARSERS Y LEAK DETECTOR)
================================================================================
 Valida:
 - HTMLResponseParser (extracción de formularios, campos, ASP.NET state)
 - JSONResponseParser (navegación segura, validación de esquemas, detección HTML)
 - LeakDetector (detección de errores SQL, stack traces, path disclosure)
 - Pruebas de integración contra los endpoints reales del servidor de prueba
================================================================================
"""

import sys
import os
import unittest

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.abspath(os.path.join(CURRENT_DIR, "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from qa_agent.core.http_client import SecurityQAClient
from qa_agent.parsers.html_parser import HTMLResponseParser
from qa_agent.parsers.json_parser import JSONResponseParser
from qa_agent.parsers.leak_detector import LeakDetector


def _victim_up(url="http://localhost:8080/Login.aspx"):
    """True si el servidor víctima responde; si no, las pruebas de integración se omiten."""
    import urllib.request
    try:
        with urllib.request.urlopen(url, timeout=2):
            return True
    except Exception:
        return False


VICTIM_UP = _victim_up()
SKIP_MSG = "Servidor víctima no disponible en http://localhost:8080"


def _read_admin_password():
    """Lee la credencial admin desde la base del laboratorio para pruebas de integración.

    Permite que la prueba inicie sesión legítimamente y así valide el parser JSON
    sobre la respuesta autenticada de /api/users (tras el endurecimiento L1).
    """
    import sqlite3
    candidates = [
        os.path.join(PROJECT_ROOT, "victim_server", "users.db"),
        "/app/users.db",
    ]
    for db_path in candidates:
        if os.path.exists(db_path):
            try:
                conn = sqlite3.connect(db_path)
                cur = conn.cursor()
                cur.execute("SELECT password FROM users WHERE username='admin'")
                row = cur.fetchone()
                conn.close()
                if row:
                    return row[0]
            except Exception:
                continue
    return None


class TestHTMLResponseParser(unittest.TestCase):
    """Pruebas para el parser HTML."""

    def test_parse_form_and_elements(self):
        sample_html = """
        <!DOCTYPE html>
        <html>
        <head>
            <title>Portal de Acceso - QA Lab</title>
            <meta name="csrf-token" content="secret_token_123" />
        </head>
        <body>
            <form id="loginForm" action="/Login.aspx" method="POST">
                <input type="hidden" name="__VIEWSTATE" value="/wEPDwULLTE=" />
                <input type="text" name="username" value="test_user" required />
                <input type="password" name="password" required />
                <select name="role">
                    <option value="user">Usuario</option>
                    <option value="admin">Administrador</option>
                </select>
                <textarea name="comments">Notas</textarea>
                <button type="submit">Ingresar</button>
            </form>
        </body>
        </html>
        """
        parser = HTMLResponseParser(sample_html, base_url="http://localhost:8080")
        self.assertEqual(parser.title, "Portal de Acceso - QA Lab")
        self.assertEqual(len(parser.forms), 1)

        form = parser.get_form(0)
        self.assertIsNotNone(form)
        self.assertEqual(form.method, "POST")
        self.assertEqual(form.action, "/Login.aspx")
        self.assertEqual(parser.resolve_action_url(form), "http://localhost:8080/Login.aspx")

        default_data = form.get_default_data()
        self.assertEqual(default_data.get("username"), "test_user")
        self.assertEqual(default_data.get("__VIEWSTATE"), "/wEPDwULLTE=")

        aspnet_state = form.get_aspnet_state_fields()
        self.assertIn("__VIEWSTATE", aspnet_state)

    @unittest.skipUnless(VICTIM_UP, SKIP_MSG)
    def test_integration_with_victim_login_page(self):
        client = SecurityQAClient(base_url="http://localhost:8080")
        resp = client.get("/Login.aspx")
        self.assertEqual(resp.status_code, 200)

        parser = HTMLResponseParser(resp.text, base_url="http://localhost:8080")
        self.assertGreater(len(parser.forms), 0)
        login_form = parser.get_form(0)
        self.assertIsNotNone(login_form.get_element("username"))
        self.assertIsNotNone(login_form.get_element("password"))


class TestJSONResponseParser(unittest.TestCase):
    """Pruebas para el parser JSON y validador de esquemas."""

    def test_safe_path_query(self):
        sample_json = """
        {
            "status": "success",
            "metadata": {
                "server_version": "1.0",
                "counts": [10, 20, 30]
            },
            "users": [
                {"id": 1, "username": "admin", "roles": ["root", "admin"]},
                {"id": 2, "username": "jdoe", "roles": ["user"]}
            ]
        }
        """
        parser = JSONResponseParser(sample_json)
        self.assertTrue(parser.is_valid_json)
        self.assertEqual(parser.query("status"), "success")
        self.assertEqual(parser.query("metadata.server_version"), "1.0")
        self.assertEqual(parser.query("metadata.counts.1"), 20)
        self.assertEqual(parser.query("users.0.username"), "admin")
        self.assertEqual(parser.query("users.1.roles.0"), "user")
        self.assertEqual(parser.query("non_existent.path", default="missing"), "missing")

    def test_schema_validation(self):
        sample_json = """
        {
            "id": 101,
            "username": "tester",
            "active": true,
            "score": 95.5
        }
        """
        parser = JSONResponseParser(sample_json)
        schema = {
            "id": int,
            "username": str,
            "active": bool,
            "score": (int, float),
        }
        is_valid, errors = parser.validate_schema(schema)
        self.assertTrue(is_valid)
        self.assertEqual(len(errors), 0)

        # Probar falla de esquema (campo faltante o tipo incorrecto)
        bad_schema = {
            "id": str,  # Esperado str pero es int
            "email": str  # Faltante
        }
        is_valid_bad, errors_bad = parser.validate_schema(bad_schema)
        self.assertFalse(is_valid_bad)
        self.assertEqual(len(errors_bad), 2)

    def test_detect_html_as_json_error(self):
        html_error = "<html><head><title>500 Error</title></head><body>Server Error</body></html>"
        parser = JSONResponseParser(html_error, content_type_header="application/json")
        self.assertFalse(parser.is_valid_json)
        self.assertTrue(parser.is_html_error_page())

    @unittest.skipUnless(VICTIM_UP, SKIP_MSG)
    def test_integration_with_victim_api_users(self):
        client = SecurityQAClient(base_url="http://localhost:8080")

        # Tras el endurecimiento L1 (CWE-306) /api/users exige sesion autenticada.
        # Sin sesion la peticion debe ser rechazada con 401.
        anon = client.get("/api/users")
        self.assertEqual(anon.status_code, 401)

        # Con sesion legitima (login) el cliente persiste las cookies y obtiene la lista.
        admin_pw = _read_admin_password()
        if not admin_pw:
            self.skipTest("No se pudo leer la credencial admin de la base de datos")
        client.post("/Login.aspx", data={"username": "admin", "password": admin_pw})

        resp = client.get("/api/users")
        self.assertEqual(resp.status_code, 200)

        parser = JSONResponseParser(resp.text)
        self.assertTrue(parser.is_valid_json)
        self.assertGreater(parser.count_items(), 0)
        first_user = parser.query("0")
        self.assertIsNotNone(first_user)
        self.assertIn("username", first_user)
        self.assertIn("email", first_user)
        # Defensa en profundidad: la respuesta nunca debe incluir el campo password.
        self.assertNotIn("password", first_user)


class TestLeakDetector(unittest.TestCase):
    """Pruebas para el detector de fugas de información."""

    def test_detect_sql_error(self):
        sample_response = "SQL Error: near \"'\": syntax error in SQL logic error or missing database"
        detector = LeakDetector(sample_response)
        findings = detector.detect_sql_errors()
        self.assertGreater(len(findings), 0)
        self.assertEqual(findings[0].category, "SQL_ERROR_DISCLOSURE")
        self.assertEqual(findings[0].severity, "ALTO")

    def test_detect_stack_trace(self):
        sample_trace = """
        Internal Error occurred:
        Traceback (most recent call last):
          File "/app/victim_server/app.py", line 170, in login
            cursor.execute(query)
        sqlite3.OperationalError: near "'": syntax error
        """
        detector = LeakDetector(sample_trace)
        findings = detector.audit_all()
        categories = [f.category for f in findings]
        self.assertIn("STACK_TRACE_DISCLOSURE", categories)
        self.assertIn("PATH_DISCLOSURE", categories)
        self.assertIn("SQL_ERROR_DISCLOSURE", categories)

    def test_detect_path_disclosure(self):
        sample_path = "Failed to load configuration from C:\\inetpub\\wwwroot\\web.config on IIS."
        detector = LeakDetector(sample_path)
        findings = detector.detect_path_disclosures()
        self.assertGreater(len(findings), 0)
        self.assertEqual(findings[0].category, "PATH_DISCLOSURE")

    def test_detect_user_enumeration(self):
        sample_login_fail = "Error: El usuario no existe en la base de datos."
        detector = LeakDetector(sample_login_fail)
        findings = detector.detect_auth_enumeration_signals()
        self.assertGreater(len(findings), 0)
        self.assertEqual(findings[0].category, "AUTH_USER_ENUMERATION")


if __name__ == "__main__":
    unittest.main()
