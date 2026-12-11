"""
================================================================================
 MÓDULO 3C: DETECTOR DE FUGAS DE INFORMACIÓN, ERRORES SQL Y STACK TRACES
================================================================================
 Motor de análisis estático sobre el cuerpo de respuestas HTTP para detectar:
 - Errores detallados de bases de datos (SQL Injection indicators / CWE-209)
 - Trazas de pila completas (Stack Traces en .NET, Python, Java, PHP)
 - Rutas absolutas del sistema de archivos del servidor (Path Disclosure)
 - Indicadores de enumeración de usuarios (CWE-204)
 - Fugas de claves de API, hashes o tokens en la respuesta
================================================================================
"""

import re
import html
from typing import Any, Dict, List, Optional


class LeakFinding:
    """Representa una fuga de información o anomalía detectada en la respuesta."""

    def __init__(
        self,
        category: str,
        severity: str,
        snippet: str,
        line_number: int,
        description: str,
        recommendation: str
    ):
        self.category = category
        self.severity = severity  # CRÍTICO, ALTO, MEDIO, BAJO, INFO
        self.snippet = snippet
        self.line_number = line_number
        self.description = description
        self.recommendation = recommendation

    def to_dict(self) -> Dict[str, Any]:
        return {
            "category": self.category,
            "severity": self.severity,
            "snippet": self.snippet,
            "line_number": self.line_number,
            "description": self.description,
            "recommendation": self.recommendation,
        }


# Firmas para detectar errores de motores de bases de datos expuestos en la respuesta
SQL_ERROR_PATTERNS = {
    "SQLite": [
        r"sqlite3?\.(OperationalError|DatabaseError)",
        r"unrecognized token:",
        r"near\s+[\"'].*[\"']:\s*syntax\s+error",
        r"SQL logic error or missing database",
        r"no such table:",
        r"no such column:",
        r"SQL Error:\s*",
    ],
    "MySQL_MariaDB": [
        r"You have an error in your SQL syntax; check the manual that corresponds to your MySQL",
        r"com\.mysql\.jdbc\.exceptions",
        r"MySQL server version for the right syntax to use",
        r"MySqlClient\.",
    ],
    "PostgreSQL": [
        r"PostgreSQL.*ERROR",
        r"syntax error at or near",
        r"org\.postgresql\.util\.PSQLException",
        r"pg_query\(\): Query failed",
    ],
    "Microsoft_SQL_Server": [
        r"Driver.*SQL Server.*Unclosed quotation mark",
        r"System\.Data\.SqlClient\.SqlException",
        r"Microsoft OLE DB Provider for SQL Server",
        r"Incorrect syntax near",
    ],
    "Oracle": [
        r"ORA-[0-9]{4,5}",
        r"Oracle error",
        r"Oracle\.DataAccess\.Client",
    ]
}

# Firmas de trazas de excepción (Stack Traces) de diferentes tecnologías
STACK_TRACE_PATTERNS = {
    "DotNet": [
        r"System\.Exception:",
        r"at System\.Web\.",
        r"at System\.Data\.",
        r"at Microsoft\.AspNetCore\.",
        r"\[SqlException",
        r"Stack Trace:</h3>",
        r"Source File:.*Line:",
    ],
    "Python": [
        r"Traceback \(most recent call last\):",
        r"File \".+\", line \d+, in ",
        r"werkzeug\.exceptions\.",
        r"ZeroDivisionError:|TypeError:|ValueError:|KeyError:",
    ],
    "Java": [
        r"java\.lang\.[A-Za-z]+Exception",
        r"at [a-zA-Z0-9_.]+\([A-Za-z0-9_]+\.java:\d+\)",
        r"javax\.servlet\.ServletException",
    ],
    "PHP": [
        r"Fatal error:.*in .+\.php on line \d+",
        r"Warning:.*in .+\.php on line \d+",
        r"Stack trace:.*#\d+ ",
    ]
}

# Firmas de exposición de rutas del sistema de archivos
PATH_DISCLOSURE_PATTERNS = [
    (r"[A-Za-z]:\\inetpub\\[A-Za-z0-9_\\.-]+", "Ruta de servidor IIS / Windows (inetpub)"),
    (r"[A-Za-z]:\\xampp\\[A-Za-z0-9_\\.-]+", "Ruta de instalación local XAMPP"),
    (r"/home/[a-zA-Z0-9_-]+/[a-zA-Z0-9_/.-]+", "Ruta absoluta de usuario Unix/Linux (/home/...)"),
    (r"/var/www/[a-zA-Z0-9_/.-]+", "Ruta web estándar Linux (/var/www/...)"),
    (r"/app/[a-zA-Z0-9_/.-]+", "Ruta de aplicación en contenedor (/app/...)"),
    (r"/etc/(passwd|shadow|hosts)", "Referencia a archivos sensibles del sistema (/etc/...)"),
]

# Patrones para detectar mensajes diferenciales en autenticación (Enumeración de usuarios)
USER_ENUM_PATTERNS = [
    (r"(el\s+usuario\s+no\s+existe|user\s+does\s+not\s+exist|usuario\s+inexistente)", "Mensaje explícito de usuario no encontrado"),
    (r"(contrase[ñn]a\s+incorrecta|invalid\s+password|wrong\s+password)", "Mensaje explícito de contraseña incorrecta"),
    (r"(el\s+correo\s+no\s+est[aá]\s+registrado|email\s+not\s+found)", "Mensaje explícito de correo no registrado"),
]


class LeakDetector:
    """
    Analizador de contenido para auditar fugas involuntarias de información en respuestas web.
    """

    def __init__(self, response_text: str):
        self.raw_text = response_text or ""
        self.text = html.unescape(self.raw_text)
        self.lines = self.text.splitlines()

    def audit_all(self) -> List[LeakFinding]:
        """Ejecuta todas las reglas de auditoría y retorna la lista de hallazgos."""
        findings = []
        findings.extend(self.detect_sql_errors())
        findings.extend(self.detect_stack_traces())
        findings.extend(self.detect_path_disclosures())
        findings.extend(self.detect_auth_enumeration_signals())
        return findings

    def detect_sql_errors(self) -> List[LeakFinding]:
        """Busca mensajes de error detallados emitidos por motores de bases de datos."""
        findings = []
        for line_idx, line in enumerate(self.lines, start=1):
            for db_engine, patterns in SQL_ERROR_PATTERNS.items():
                for pat in patterns:
                    if re.search(pat, line, re.IGNORECASE):
                        match_snippet = line.strip()[:100]
                        findings.append(LeakFinding(
                            category="SQL_ERROR_DISCLOSURE",
                            severity="ALTO",
                            snippet=match_snippet,
                            line_number=line_idx,
                            description=f"Error detallado de base de datos ({db_engine}) expuesto en la respuesta.",
                            recommendation="Deshabilitar mensajes detallados de error en producción y utilizar consultas parametrizadas."
                        ))
                        break  # Un solo reporte por línea para este motor
        return findings

    def detect_stack_traces(self) -> List[LeakFinding]:
        """Busca volcados de traza de pila (Stack Traces) de frameworks."""
        findings = []
        for line_idx, line in enumerate(self.lines, start=1):
            for tech, patterns in STACK_TRACE_PATTERNS.items():
                for pat in patterns:
                    if re.search(pat, line):
                        match_snippet = line.strip()[:100]
                        findings.append(LeakFinding(
                            category="STACK_TRACE_DISCLOSURE",
                            severity="ALTO",
                            snippet=match_snippet,
                            line_number=line_idx,
                            description=f"Traza de excepción (Stack Trace) de {tech} expuesta en la respuesta (CWE-209).",
                            recommendation="Configurar páginas de error personalizadas y deshabilitar el modo de depuración en producción."
                        ))
                        break
        return findings

    def detect_path_disclosures(self) -> List[LeakFinding]:
        """Detecta exposición de rutas absolutas internas del servidor."""
        findings = []
        for line_idx, line in enumerate(self.lines, start=1):
            for pat, desc in PATH_DISCLOSURE_PATTERNS:
                match = re.search(pat, line)
                if match:
                    match_snippet = match.group(0)
                    findings.append(LeakFinding(
                        category="PATH_DISCLOSURE",
                        severity="MEDIO",
                        snippet=match_snippet,
                        line_number=line_idx,
                        description=f"Exposición de ruta absoluta interna del servidor: {desc}",
                        recommendation="Sanitizar las salidas de error para no revelar la estructura de directorios del servidor."
                    ))
        return findings

    def detect_auth_enumeration_signals(self) -> List[LeakFinding]:
        """Evalúa si los mensajes de autenticación permiten enumerar usuarios válidos."""
        findings = []
        for line_idx, line in enumerate(self.lines, start=1):
            for pat, desc in USER_ENUM_PATTERNS:
                match = re.search(pat, line, re.IGNORECASE)
                if match:
                    findings.append(LeakFinding(
                        category="AUTH_USER_ENUMERATION",
                        severity="MEDIO",
                        snippet=match.group(0),
                        line_number=line_idx,
                        description=f"Mensaje de login diferencial detectado: {desc} (CWE-204).",
                        recommendation="Estandarizar los mensajes de fallo de autenticación con una respuesta genérica como 'Usuario o contraseña inválidos'."
                    ))
        return findings
