"""
================================================================================
 PRUEBAS UNITARIAS Y DE INTEGRACIÓN: MÓDULOS 1 Y 2
================================================================================
 Ejecuta pruebas funcionales sobre el Cliente HTTP y las utilidades de codificación.
"""

import sys
import os
import unittest

# Asegurar que qa_agent esté en el PATH
CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.abspath(os.path.join(CURRENT_DIR, "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from qa_agent.core.encoders import InputEncoder, JSONFuzzer
from qa_agent.core.http_client import SecurityQAClient, ResponseCategory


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


class TestInputEncoders(unittest.TestCase):
    """Pruebas del Módulo 2: Codificadores y transformaciones."""

    def test_url_encoding_variants(self):
        sample = "admin user&id=1"
        std_encoded = InputEncoder.url_encode(sample)
        self.assertIn("%26", std_encoded)

        double_encoded = InputEncoder.double_url_encode(sample)
        self.assertIn("%2526", double_encoded)

        all_encoded = InputEncoder.all_chars_url_encode("ABC")
        self.assertEqual(all_encoded, "%41%42%43")

        unicode_iis = InputEncoder.unicode_iis_encode("ABC")
        self.assertEqual(unicode_iis, "%u0041%u0042%u0043")

    def test_base64_variants(self):
        sample = "Prueba de Integración QA & Diagnostic"
        b64_std = InputEncoder.b64_encode(sample)
        decoded = InputEncoder.b64_decode(b64_std).decode("utf-8")
        self.assertEqual(decoded, sample)

        # Probar Base64 URL-safe y sin padding
        b64_nopad = InputEncoder.b64_encode("hello world??", url_safe=True, strip_padding=True)
        self.assertFalse(b64_nopad.endswith("="))
        decoded_nopad = InputEncoder.b64_decode(b64_nopad).decode("utf-8")
        self.assertEqual(decoded_nopad, "hello world??")

    def test_json_fuzzer(self):
        cases = JSONFuzzer.generate_type_juggling_cases("user_id", 100)
        self.assertGreater(len(cases), 5)
        self.assertIsInstance(cases[0]["user_id"], str)
        self.assertIsInstance(cases[1]["user_id"], int)
        self.assertIsInstance(cases[6]["user_id"], list)

        # Probar JSON malformado
        base = {"name": "test", "active": True}
        trailing = JSONFuzzer.generate_malformed_json(base, "trailing_comma")
        self.assertTrue(trailing.endswith(",\n}"))

        # Probar JSON anidado
        nested = JSONFuzzer.generate_deeply_nested_json(depth=10, key="node")
        self.assertIn('"node":', nested)


class TestHttpClientIntegration(unittest.TestCase):
    """Pruebas del Módulo 1 contra el servidor local de prueba (puerto 8080)."""

    @classmethod
    def setUpClass(cls):
        cls.client = SecurityQAClient(base_url="http://localhost:8080")

    @unittest.skipUnless(VICTIM_UP, SKIP_MSG)
    def test_01_get_login_page_audit(self):
        audit = self.client.get("/Login.aspx")
        self.assertEqual(audit.status_code, 200)
        self.assertEqual(audit.category, ResponseCategory.SUCCESS)
        self.assertGreater(audit.elapsed_ms, 0)
        self.assertIn("missing_security_headers", audit.summary())

    @unittest.skipUnless(VICTIM_UP, SKIP_MSG)
    def test_02_session_cookie_tracking(self):
        self.client.clear_cookies()
        self.assertIsNone(self.client.get_cookie("session_id"))

        # Simular petición que interactúa con el servidor
        audit = self.client.get("/Login.aspx")
        self.assertIsNotNone(audit)

    def test_03_csrf_extraction(self):
        # Probar extractor de tokens con HTML sintético de prueba
        sample_html = '''
        <html>
        <head><meta name="csrf-token" content="mock_token_abc_123" /></head>
        <body>
            <form action="/login" method="POST">
                <input type="hidden" name="__RequestVerificationToken" value="aspnet_token_xyz" />
                <input type="text" name="username" />
            </form>
        </body>
        </html>
        '''
        tokens = self.client.extract_csrf_tokens(sample_html)
        self.assertEqual(tokens.get("csrf-token"), "mock_token_abc_123")
        self.assertEqual(tokens.get("__RequestVerificationToken"), "aspnet_token_xyz")


if __name__ == "__main__":
    unittest.main()
