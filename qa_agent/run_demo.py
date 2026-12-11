#!/usr/bin/env python3
"""
Demostración interactiva de los Módulos 1 y 2 del Agente de QA y Diagnóstico.
"""

import sys
import os
import json

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.abspath(os.path.join(CURRENT_DIR, ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from qa_agent.core.http_client import SecurityQAClient
from qa_agent.core.encoders import InputEncoder, JSONFuzzer
from qa_agent.parsers.html_parser import HTMLResponseParser
from qa_agent.parsers.json_parser import JSONResponseParser
from qa_agent.parsers.leak_detector import LeakDetector
from qa_agent.environment.system_info import SystemInspector
from qa_agent.environment.tool_checker import ToolChecker
from qa_agent.environment.privilege_checker import PrivilegeChecker


def main():
    print("=" * 70)
    print(" [QA AGENT] DEMOSTRACIÓN DE LOS MÓDULOS 1, 2, 3 Y 4")
    print("=" * 70)

    # 1. Prueba del Módulo 1: Cliente HTTP
    print("\n--- 1. AUDITORÍA HTTP Y DIAGNÓSTICO DE RESPUESTAS (Módulo 1) ---")
    client = SecurityQAClient(base_url="http://localhost:8080")

    audit = client.get("/Login.aspx")
    print(f"[*] GET /Login.aspx -> Código HTTP: {audit.status_code}")
    print(f"[*] Clasificación de la respuesta: {audit.category.value}")
    print(f"[*] Tiempo de respuesta: {audit.elapsed_ms:.2f} ms")
    print(f"[*] Cabeceras de seguridad ausentes (OWASP): {', '.join(audit.missing_security_headers)}")

    # 2. Prueba del Módulo 2: Codificadores y Fuzzer
    print("\n--- 2. CODIFICACIÓN Y GENERACIÓN DE PARÁMETROS (Módulo 2) ---")
    sample_param = "test_user' OR '1'='1"
    print(f"[*] Entrada original: {sample_param}")
    print(f"[*] URL Encoded estándar: {InputEncoder.url_encode(sample_param)}")
    print(f"[*] Double URL Encoded:   {InputEncoder.double_url_encode(sample_param)}")
    print(f"[*] Base64 (URL-safe):    {InputEncoder.b64_encode(sample_param, url_safe=True)}")

    # 3. Prueba del Módulo 3: Parsers y Detección de Fugas
    print("\n--- 3. PARSERS DE RESPUESTA Y DETECCIÓN DE ANOMALÍAS (Módulo 3) ---")

    # A. HTML Parser sobre /Login.aspx
    html_parser = HTMLResponseParser(audit.text, base_url="http://localhost:8080")
    print(f"[*] Título de la página: '{html_parser.title}'")
    form = html_parser.get_form(0)
    if form:
        print(f"[*] Formulario detectado: Action='{form.action}' Method='{form.method}'")
        print(f"[*] Controles en el formulario: {[e.name for e in form.elements if e.name]}")

    # B. JSON Parser sobre /api/users
    api_resp = client.get("/api/users")
    json_parser = JSONResponseParser(api_resp.text)
    print(f"\n[*] GET /api/users -> JSON Válido: {json_parser.is_valid_json}")
    print(f"[*] Cantidad de usuarios en la respuesta: {json_parser.count_items()}")
    print(f"[*] Consulta dot-notation ('0.username'): {json_parser.query('0.username')}")
    print(f"[*] Consulta dot-notation ('0.email'):    {json_parser.query('0.email')}")

    # C. LeakDetector evaluando respuesta ante entrada anómala
    err_resp = client.post("/Login.aspx", data={"username": "admin' OR (", "password": "123"})
    leak_detector = LeakDetector(err_resp.text)
    findings = leak_detector.audit_all()
    print(f"\n[*] Análisis de fugas de información ante entrada con comillas:")
    print(f"[*] Hallazgos de seguridad detectados: {len(findings)}")
    for f in findings:
        print(f"    -> [{f.severity}] {f.category}: {f.description}")
        print(f"       Fragmento: {f.snippet}")

    print("\n[+] Módulos 1, 2 y 3 operativos y verificados exitosamente.")

    # 4. Prueba del Módulo 4: Diagnóstico del Entorno Local
    print("\n--- 4. DIAGNÓSTICO DEL ENTORNO LOCAL (Módulo 4) ---")

    # A. SystemInspector
    inspector = SystemInspector()
    os_info = inspector.os_info()
    svc = inspector.service_account_info()
    print(f"[*] Sistema operativo: {os_info['system']} ({os_info['machine']})")
    print(f"[*] Python: {inspector.python_info()['version']}")
    print(f"[*] Usuario del servicio: {svc['username']} | ¿root/admin?: {svc.get('is_root')}")
    sensitive_keys = inspector.list_sensitive_env_keys()
    print(f"[*] Variables de entorno sensibles detectadas (sólo nombres): {len(sensitive_keys)}")

    # B. ToolChecker
    checker = ToolChecker(query_versions=True)
    tool_summary = checker.summary()
    print(f"\n[*] Herramientas disponibles ({tool_summary['available_count']}/{tool_summary['total_checked']}): "
          f"{', '.join(tool_summary['available'])}")
    print(f"[*] Herramientas ausentes: {', '.join(tool_summary['missing'])}")

    # C. PrivilegeChecker sobre rutas sensibles del laboratorio
    priv = PrivilegeChecker()
    lab_paths = [
        os.path.join(PROJECT_ROOT, "victim_server", "users.db"),
        os.path.join(PROJECT_ROOT, "victim_server", "publish", "web.config"),
    ]
    audit = priv.audit_paths(lab_paths)
    print(f"\n[*] Nivel de privilegios del proceso: {audit['process_privileges'].get('privilege_level')}")
    print(f"[*] Hallazgos de permisos inseguros: {audit['findings_count']}")
    for f in audit["permission_findings"]:
        print(f"    -> [{f['severity']}] {os.path.basename(f['path'])} ({f['mode_octal']}): {f['issue']}")

    print("\n[+] Módulos 1, 2, 3 y 4 operativos y verificados exitosamente.")


if __name__ == "__main__":
    main()
