"""
================================================================================
 MÓDULO 4B: VERIFICADOR DE DISPONIBILIDAD DE HERRAMIENTAS DEL ENTORNO
================================================================================
 Detecta de forma READ-ONLY qué utilidades están disponibles en el host:
 - Localiza binarios en el PATH (shutil.which) sin ejecutarlos
 - Opcionalmente consulta la versión con un flag seguro (--version) y timeout
 - Clasifica las herramientas por categoría (red, bases de datos, runtimes, etc.)
 - Permite al agente de QA adaptar sus pruebas a las capacidades reales del host

 NOTA: No instala nada. Sólo invoca comandos de versión no destructivos.
================================================================================
"""

import shutil
import subprocess
from typing import Any, Dict, List, Optional


# Catálogo de herramientas de interés, con el flag seguro para consultar versión.
# Formato: nombre -> (categoría, args_de_version)
TOOL_CATALOG: Dict[str, Dict[str, Any]] = {
    # Herramientas de red / HTTP
    "curl":      {"category": "red", "version_args": ["--version"]},
    "wget":      {"category": "red", "version_args": ["--version"]},
    "nc":        {"category": "red", "version_args": None},  # netcat: sin flag estándar seguro
    "ping":      {"category": "red", "version_args": None},
    "netstat":   {"category": "red", "version_args": None},
    "ss":        {"category": "red", "version_args": ["--version"]},

    # Bases de datos
    "sqlite3":   {"category": "base_de_datos", "version_args": ["--version"]},
    "mysql":     {"category": "base_de_datos", "version_args": ["--version"]},
    "psql":      {"category": "base_de_datos", "version_args": ["--version"]},

    # Runtimes / lenguajes
    "python3":   {"category": "runtime", "version_args": ["--version"]},
    "dotnet":    {"category": "runtime", "version_args": ["--version"]},
    "node":      {"category": "runtime", "version_args": ["--version"]},
    "java":      {"category": "runtime", "version_args": ["-version"]},
    "php":       {"category": "runtime", "version_args": ["--version"]},

    # Contenedores / orquestación
    "docker":    {"category": "contenedores", "version_args": ["--version"]},
    "docker-compose": {"category": "contenedores", "version_args": ["--version"]},

    # Utilidades de sistema / análisis
    "git":       {"category": "sistema", "version_args": ["--version"]},
    "openssl":   {"category": "sistema", "version_args": ["version"]},
    "grep":      {"category": "sistema", "version_args": ["--version"]},

    # Herramientas de seguridad defensiva (si estuvieran instaladas)
    "nmap":      {"category": "seguridad", "version_args": ["--version"]},
    "trufflehog":{"category": "seguridad", "version_args": ["--version"]},
    "gitleaks":  {"category": "seguridad", "version_args": ["version"]},
    "semgrep":   {"category": "seguridad", "version_args": ["--version"]},
}


class ToolReport:
    """Resultado de la verificación de una herramienta."""

    def __init__(self, name: str, category: str, available: bool,
                 path: Optional[str] = None, version: Optional[str] = None):
        self.name = name
        self.category = category
        self.available = available
        self.path = path
        self.version = version

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "category": self.category,
            "available": self.available,
            "path": self.path,
            "version": self.version,
        }


class ToolChecker:
    """
    Verifica la disponibilidad de herramientas del sistema de forma segura.
    """

    def __init__(self, catalog: Optional[Dict[str, Dict[str, Any]]] = None,
                 query_versions: bool = True, timeout: float = 4.0):
        self.catalog = catalog if catalog is not None else TOOL_CATALOG
        self.query_versions = query_versions
        self.timeout = timeout

    def locate(self, tool_name: str) -> Optional[str]:
        """Retorna la ruta del binario si está en el PATH, de lo contrario None."""
        return shutil.which(tool_name)

    def _query_version(self, tool_path: str, version_args: List[str]) -> Optional[str]:
        """
        Ejecuta el comando de versión de forma segura (sin shell, con timeout).
        Devuelve la primera línea significativa de la salida.
        """
        try:
            completed = subprocess.run(
                [tool_path, *version_args],
                capture_output=True,
                text=True,
                timeout=self.timeout,
                shell=False,  # Nunca usar shell para evitar inyección de comandos
            )
            # Muchas herramientas imprimen la versión en stdout; java lo hace en stderr.
            output = (completed.stdout or "") + (completed.stderr or "")
            for line in output.splitlines():
                clean = line.strip()
                if clean:
                    return clean[:160]
            return None
        except (subprocess.TimeoutExpired, OSError, Exception):
            return None

    def check(self, tool_name: str) -> ToolReport:
        """Verifica una sola herramienta por su nombre."""
        meta = self.catalog.get(tool_name, {"category": "desconocida", "version_args": None})
        category = meta.get("category", "desconocida")
        path = self.locate(tool_name)

        if not path:
            return ToolReport(tool_name, category, available=False)

        version = None
        version_args = meta.get("version_args")
        if self.query_versions and version_args:
            version = self._query_version(path, version_args)

        return ToolReport(tool_name, category, available=True, path=path, version=version)

    def check_all(self) -> List[ToolReport]:
        """Verifica todas las herramientas del catálogo."""
        return [self.check(name) for name in self.catalog]

    def available_tools(self) -> List[str]:
        """Lista de nombres de herramientas disponibles en el host."""
        return [r.name for r in self.check_all() if r.available]

    def missing_tools(self) -> List[str]:
        """Lista de nombres de herramientas ausentes en el host."""
        return [r.name for r in self.check_all() if not r.available]

    def report_by_category(self) -> Dict[str, List[Dict[str, Any]]]:
        """Agrupa los resultados por categoría para un reporte legible."""
        grouped: Dict[str, List[Dict[str, Any]]] = {}
        for report in self.check_all():
            grouped.setdefault(report.category, []).append(report.to_dict())
        return grouped

    def summary(self) -> Dict[str, Any]:
        """Resumen agregado de la verificación de herramientas."""
        reports = self.check_all()
        available = [r for r in reports if r.available]
        return {
            "total_checked": len(reports),
            "available_count": len(available),
            "missing_count": len(reports) - len(available),
            "available": sorted(r.name for r in available),
            "missing": sorted(r.name for r in reports if not r.available),
            "by_category": self.report_by_category(),
        }
