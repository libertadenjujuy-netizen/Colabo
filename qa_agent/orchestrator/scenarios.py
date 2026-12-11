"""
================================================================================
 MÓDULO 5A: ESCENARIOS DE AUDITORÍA (CHECKS REUTILIZABLES)
================================================================================
 Define una estructura común de hallazgo (Finding) y un conjunto de chequeos
 de QA/seguridad que reutilizan los módulos 1-4:
 - Módulo 1 (SecurityQAClient): cabeceras de seguridad, cookies, códigos HTTP
 - Módulo 2 (InputEncoder/JSONFuzzer): generación de entradas de prueba
 - Módulo 3 (HTMLResponseParser/JSONResponseParser/LeakDetector): análisis de respuesta
 - Módulo 4 (SystemInspector/ToolChecker/PrivilegeChecker): diagnóstico del entorno

 Todos los chequeos son de diagnóstico (no destructivos) sobre el laboratorio local.
================================================================================
"""

from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional


# Orden de severidad para priorización en reportes
SEVERITY_RANK = {"CRÍTICO": 0, "ALTO": 1, "MEDIO": 2, "BAJO": 3, "INFO": 4}


@dataclass
class Finding:
    """Estructura unificada de hallazgo para todo el pipeline de auditoría."""
    check_id: str
    title: str
    severity: str          # CRÍTICO, ALTO, MEDIO, BAJO, INFO
    category: str          # p.ej. "HTTP_HEADERS", "INFO_DISCLOSURE", "FILE_PERMISSIONS"
    status: str            # "VULNERABLE", "OK", "INFO", "ERROR"
    description: str
    evidence: str = ""
    recommendation: str = ""
    cwe: Optional[str] = None
    target: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ScenarioResult:
    """Resultado agregado de un escenario (grupo de chequeos)."""
    scenario_id: str
    name: str
    findings: List[Finding] = field(default_factory=list)
    error: Optional[str] = None

    def add(self, finding: Finding):
        self.findings.append(finding)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "scenario_id": self.scenario_id,
            "name": self.name,
            "error": self.error,
            "findings": [f.to_dict() for f in self.findings],
            "findings_count": len(self.findings),
        }


# =============================================================================
#  ESCENARIOS BASADOS EN HTTP (Módulos 1 + 3)
# =============================================================================
class HttpSecurityScenarios:
    """
    Escenarios de auditoría sobre endpoints HTTP del laboratorio.
    Reutiliza SecurityQAClient (M1) y los parsers/LeakDetector (M3).
    """

    def __init__(self, client, html_parser_cls, json_parser_cls, leak_detector_cls):
        self.client = client
        self.HTMLParser = html_parser_cls
        self.JSONParser = json_parser_cls
        self.LeakDetector = leak_detector_cls

    # ---- Chequeo 1: Cabeceras de seguridad ---------------------------------
    def check_security_headers(self, path: str = "/Login.aspx") -> ScenarioResult:
        result = ScenarioResult("HTTP-HEADERS", "Cabeceras de seguridad HTTP (OWASP)")
        try:
            resp = self.client.get(path)
            missing = resp.missing_security_headers
            if missing:
                result.add(Finding(
                    check_id="HTTP-HEADERS-01",
                    title="Cabeceras de seguridad ausentes",
                    severity="MEDIO",
                    category="HTTP_HEADERS",
                    status="VULNERABLE",
                    description=f"El endpoint no define {len(missing)} cabeceras de seguridad recomendadas.",
                    evidence=", ".join(missing),
                    recommendation="Agregar las cabeceras faltantes (HSTS, X-Content-Type-Options, "
                                   "X-Frame-Options, Content-Security-Policy, Referrer-Policy).",
                    cwe="CWE-693",
                    target=resp.url,
                ))
            else:
                result.add(Finding(
                    check_id="HTTP-HEADERS-01",
                    title="Cabeceras de seguridad presentes",
                    severity="INFO",
                    category="HTTP_HEADERS",
                    status="OK",
                    description="Todas las cabeceras de seguridad recomendadas están presentes.",
                    target=resp.url,
                ))
        except Exception as e:
            result.error = f"No se pudo auditar cabeceras: {e}"
        return result

    # ---- Chequeo 2: Atributos de seguridad de cookies ----------------------
    def check_cookie_flags(self, path: str = "/Login.aspx") -> ScenarioResult:
        result = ScenarioResult("HTTP-COOKIES", "Atributos de seguridad de cookies")
        try:
            resp = self.client.get(path)
            if not resp.cookies_audit:
                result.add(Finding(
                    check_id="HTTP-COOKIES-00",
                    title="Sin cookies en la respuesta",
                    severity="INFO",
                    category="HTTP_COOKIES",
                    status="INFO",
                    description="El endpoint no establece cookies en esta respuesta.",
                    target=resp.url,
                ))
                return result

            for cookie in resp.cookies_audit:
                problems = []
                if not cookie.get("secure"):
                    problems.append("falta Secure")
                if not cookie.get("httponly"):
                    problems.append("falta HttpOnly")
                if cookie.get("samesite") == "NotSpecified":
                    problems.append("falta SameSite")

                if problems:
                    result.add(Finding(
                        check_id=f"HTTP-COOKIES-{cookie['name']}",
                        title=f"Cookie '{cookie['name']}' con atributos inseguros",
                        severity="MEDIO",
                        category="HTTP_COOKIES",
                        status="VULNERABLE",
                        description="La cookie no define todos los atributos de seguridad recomendados.",
                        evidence="; ".join(problems),
                        recommendation="Configurar los atributos Secure, HttpOnly y SameSite en las cookies de sesión.",
                        cwe="CWE-614",
                        target=resp.url,
                    ))
        except Exception as e:
            result.error = f"No se pudo auditar cookies: {e}"
        return result

    # ---- Chequeo 3: Fuga de errores SQL ante entrada anómala ----------------
    def check_sql_error_disclosure(self, path: str = "/Login.aspx",
                                   field_name: str = "username") -> ScenarioResult:
        result = ScenarioResult("INFO-SQLERR", "Divulgación de errores SQL (CWE-209)")
        try:
            # Entrada con comilla desbalanceada para provocar un error de parseo SQL.
            payload = {field_name: "admin' OR (", "password": "x"}
            resp = self.client.post(path, data=payload)
            detector = self.LeakDetector(resp.text)
            leaks = detector.audit_all()

            if leaks:
                for leak in leaks:
                    result.add(Finding(
                        check_id="INFO-SQLERR-01",
                        title=leak.category,
                        severity=leak.severity,
                        category="INFO_DISCLOSURE",
                        status="VULNERABLE",
                        description=leak.description,
                        evidence=leak.snippet,
                        recommendation=leak.recommendation,
                        cwe="CWE-209",
                        target=resp.url,
                    ))
            else:
                result.add(Finding(
                    check_id="INFO-SQLERR-01",
                    title="Sin fugas de error ante entrada anómala",
                    severity="INFO",
                    category="INFO_DISCLOSURE",
                    status="OK",
                    description="La aplicación no expuso errores detallados ante una entrada malformada.",
                    target=resp.url,
                ))
        except Exception as e:
            result.error = f"No se pudo auditar divulgación SQL: {e}"
        return result

    # ---- Chequeo 4: Exposición de datos en API sin autenticación -----------
    def check_unauthenticated_data_exposure(self, path: str = "/api/users") -> ScenarioResult:
        result = ScenarioResult("AUTH-APIEXP", "Exposición de datos sin autenticación (CWE-306)")
        try:
            # Cliente sin credenciales/token.
            self.client.clear_auth()
            resp = self.client.get(path)
            parser = self.JSONParser(resp.text)

            if resp.status_code == 200 and parser.is_valid_json and parser.count_items() > 0:
                # ¿La respuesta incluye campos sensibles como contraseñas?
                sensitive_leak = self._json_contains_sensitive_fields(parser)
                sev = "CRÍTICO" if sensitive_leak else "ALTO"
                result.add(Finding(
                    check_id="AUTH-APIEXP-01",
                    title="Endpoint de datos accesible sin autenticación",
                    severity=sev,
                    category="BROKEN_ACCESS_CONTROL",
                    status="VULNERABLE",
                    description=f"El endpoint devolvió {parser.count_items()} registros sin requerir autenticación."
                                + (" La respuesta incluye campos sensibles (p.ej. contraseñas)."
                                   if sensitive_leak else ""),
                    evidence=f"HTTP {resp.status_code}; campos: {self._json_field_names(parser)}",
                    recommendation="Exigir autenticación y autorización en endpoints de datos; "
                                   "nunca exponer contraseñas/hashes en respuestas de API.",
                    cwe="CWE-306",
                    target=resp.url,
                ))
            else:
                result.add(Finding(
                    check_id="AUTH-APIEXP-01",
                    title="Endpoint de datos protegido o vacío",
                    severity="INFO",
                    category="BROKEN_ACCESS_CONTROL",
                    status="OK",
                    description=f"El endpoint respondió HTTP {resp.status_code} sin exponer datos de usuarios.",
                    target=resp.url,
                ))
        except Exception as e:
            result.error = f"No se pudo auditar exposición de API: {e}"
        return result

    @staticmethod
    def _json_field_names(parser) -> List[str]:
        first = parser.query("0")
        if isinstance(first, dict):
            return list(first.keys())
        if isinstance(parser.data, dict):
            return list(parser.data.keys())
        return []

    def _json_contains_sensitive_fields(self, parser) -> bool:
        sensitive = ("password", "passwd", "pwd", "contrasena", "contraseña", "secret", "hash", "token")
        fields = [f.lower() for f in self._json_field_names(parser)]
        return any(any(s in f for s in sensitive) for f in fields)

    # ---- Chequeo 5: Enumeración de usuarios en login -----------------------
    def check_user_enumeration(self, path: str = "/Login.aspx") -> ScenarioResult:
        result = ScenarioResult("AUTH-ENUM", "Enumeración de usuarios en login (CWE-204)")
        try:
            detector_cls = self.LeakDetector
            # Usuario inexistente vs. usuario válido con contraseña incorrecta.
            r_nouser = self.client.post(path, data={"username": "zzz_inexistente", "password": "x"})
            r_baduser = self.client.post(path, data={"username": "admin", "password": "wrong_pass"})

            findings_nouser = detector_cls(r_nouser.text).detect_auth_enumeration_signals()
            findings_baduser = detector_cls(r_baduser.text).detect_auth_enumeration_signals()

            # Señal diferencial: mensajes distintos entre ambos casos.
            differential = (r_nouser.text.strip() != r_baduser.text.strip())

            if findings_nouser or findings_baduser or differential:
                evidence = []
                if findings_nouser:
                    evidence.append(f"usuario inexistente: {findings_nouser[0].snippet}")
                if findings_baduser:
                    evidence.append(f"contraseña incorrecta: {findings_baduser[0].snippet}")
                if differential and not (findings_nouser or findings_baduser):
                    evidence.append("respuestas diferentes entre usuario inexistente y contraseña incorrecta")
                result.add(Finding(
                    check_id="AUTH-ENUM-01",
                    title="Posible enumeración de usuarios",
                    severity="MEDIO",
                    category="AUTH",
                    status="VULNERABLE",
                    description="Los mensajes de error permiten distinguir usuarios válidos de inexistentes.",
                    evidence=" | ".join(evidence),
                    recommendation="Usar un mensaje genérico de fallo: 'Usuario o contraseña inválidos'.",
                    cwe="CWE-204",
                    target=r_nouser.url,
                ))
            else:
                result.add(Finding(
                    check_id="AUTH-ENUM-01",
                    title="Sin señales de enumeración de usuarios",
                    severity="INFO",
                    category="AUTH",
                    status="OK",
                    description="Los mensajes de fallo de autenticación no permiten enumerar usuarios.",
                    target=r_nouser.url,
                ))
        except Exception as e:
            result.error = f"No se pudo auditar enumeración de usuarios: {e}"
        return result

    def run_all(self) -> List[ScenarioResult]:
        return [
            self.check_security_headers(),
            self.check_cookie_flags(),
            self.check_sql_error_disclosure(),
            self.check_unauthenticated_data_exposure(),
            self.check_user_enumeration(),
        ]


# =============================================================================
#  ESCENARIOS BASADOS EN EL ENTORNO LOCAL (Módulo 4)
# =============================================================================
class EnvironmentScenarios:
    """
    Escenarios de auditoría del entorno local (postura de configuración/permisos).
    Reutiliza SystemInspector, ToolChecker y PrivilegeChecker (M4).
    """

    def __init__(self, system_inspector, privilege_checker, sensitive_paths: List[str]):
        self.inspector = system_inspector
        self.priv = privilege_checker
        self.sensitive_paths = sensitive_paths

    # ---- Chequeo: ¿el servicio corre como root/admin? ----------------------
    def check_least_privilege(self) -> ScenarioResult:
        result = ScenarioResult("ENV-PRIV", "Principio de mínimo privilegio del servicio")
        try:
            privs = self.priv.process_privileges()
            is_elevated = privs.get("is_root") or privs.get("is_admin")
            if is_elevated:
                result.add(Finding(
                    check_id="ENV-PRIV-01",
                    title="El servicio corre con privilegios elevados",
                    severity="ALTO",
                    category="PRIVILEGE",
                    status="VULNERABLE",
                    description="El proceso se ejecuta como root/administrador, violando el mínimo privilegio.",
                    evidence=str(privs.get("privilege_level")),
                    recommendation="Ejecutar el servicio web con una cuenta dedicada sin privilegios.",
                    cwe="CWE-250",
                ))
            else:
                result.add(Finding(
                    check_id="ENV-PRIV-01",
                    title="El servicio corre sin privilegios elevados",
                    severity="INFO",
                    category="PRIVILEGE",
                    status="OK",
                    description="El proceso no se ejecuta como root/administrador.",
                    evidence=str(privs.get("privilege_level")),
                ))
        except Exception as e:
            result.error = f"No se pudo auditar privilegios: {e}"
        return result

    # ---- Chequeo: permisos inseguros sobre archivos sensibles --------------
    def check_file_permissions(self) -> ScenarioResult:
        result = ScenarioResult("ENV-PERMS", "Permisos de archivos sensibles")
        try:
            audit = self.priv.audit_paths(self.sensitive_paths)
            if audit["findings_count"] == 0:
                result.add(Finding(
                    check_id="ENV-PERMS-00",
                    title="Sin permisos inseguros detectados",
                    severity="INFO",
                    category="FILE_PERMISSIONS",
                    status="OK",
                    description="Las rutas sensibles auditadas no presentan permisos inseguros.",
                ))
            for pf in audit["permission_findings"]:
                result.add(Finding(
                    check_id="ENV-PERMS-01",
                    title=pf["issue"],
                    severity=pf["severity"],
                    category="FILE_PERMISSIONS",
                    status="VULNERABLE",
                    description=pf["issue"],
                    evidence=f"{pf['path']} (modo {pf['mode_octal']})",
                    recommendation=pf["recommendation"],
                    cwe="CWE-732",
                    target=pf["path"],
                ))
        except Exception as e:
            result.error = f"No se pudo auditar permisos de archivos: {e}"
        return result

    # ---- Chequeo: secretos en variables de entorno -------------------------
    def check_env_secrets(self) -> ScenarioResult:
        result = ScenarioResult("ENV-SECRETS", "Secretos en variables de entorno")
        try:
            keys = self.inspector.list_sensitive_env_keys()
            if keys:
                result.add(Finding(
                    check_id="ENV-SECRETS-01",
                    title="Variables de entorno potencialmente sensibles",
                    severity="BAJO",
                    category="SECRETS_MANAGEMENT",
                    status="INFO",
                    description=f"Se detectaron {len(keys)} variables cuyo nombre sugiere secretos. "
                                "Revisar que no se expongan en logs, errores o respuestas.",
                    evidence=", ".join(keys),
                    recommendation="Gestionar secretos con un vault/secret manager y evitar imprimirlos.",
                    cwe="CWE-526",
                ))
            else:
                result.add(Finding(
                    check_id="ENV-SECRETS-01",
                    title="Sin variables de entorno sensibles evidentes",
                    severity="INFO",
                    category="SECRETS_MANAGEMENT",
                    status="OK",
                    description="No se detectaron nombres de variables que sugieran secretos.",
                ))
        except Exception as e:
            result.error = f"No se pudo auditar secretos de entorno: {e}"
        return result

    def run_all(self) -> List[ScenarioResult]:
        return [
            self.check_least_privilege(),
            self.check_file_permissions(),
            self.check_env_secrets(),
        ]
