"""
================================================================================
 MÓDULO 4A: DIAGNÓSTICO DEL SISTEMA OPERATIVO Y DEL USUARIO DEL SERVICIO
================================================================================
 Recolección segura y READ-ONLY de información del entorno de ejecución local:
 - Identificación del sistema operativo, arquitectura y kernel
 - Versión de Python y rutas del intérprete
 - Usuario efectivo bajo el que corre el proceso (service account)
 - Directorio de trabajo, variables de entorno relevantes (no sensibles)
 - Recursos básicos (CPUs lógicas, memoria disponible cuando es posible)

 NOTA: Este módulo NO ejecuta acciones ofensivas ni recolecta secretos.
 Sólo inventaría el entorno para que el agente de QA adapte sus pruebas.
================================================================================
"""

import os
import sys
import platform
import getpass
import socket
from typing import Any, Dict, List, Optional


# Variables de entorno consideradas sensibles: NUNCA se exponen con su valor.
_SENSITIVE_ENV_HINTS = (
    "KEY", "TOKEN", "SECRET", "PASS", "PWD", "CRED", "AUTH", "PRIVATE", "SIGNATURE"
)

# Variables de entorno de interés diagnóstico que sí pueden mostrarse.
_SAFE_ENV_VARS = (
    "PATH", "HOME", "USER", "LOGNAME", "SHELL", "LANG", "PWD",
    "PORT", "ASPNETCORE_URLS", "ASPNETCORE_ENVIRONMENT",
    "PYTHONPATH", "VIRTUAL_ENV", "TMPDIR", "OS", "HOSTNAME",
)


class SystemInspector:
    """
    Inspector de entorno de ejecución. Todas las operaciones son de sólo lectura.
    """

    def __init__(self):
        self._uname = platform.uname()

    # ------------------------------------------------------------------ #
    #  Identidad del sistema operativo
    # ------------------------------------------------------------------ #
    def os_info(self) -> Dict[str, Any]:
        """Retorna información del sistema operativo y la plataforma."""
        return {
            "system": self._uname.system,            # Linux / Windows / Darwin
            "node_name": self._uname.node,
            "release": self._uname.release,
            "version": self._uname.version,
            "machine": self._uname.machine,          # x86_64 / arm64 ...
            "processor": self._uname.processor,
            "platform": platform.platform(),
            "is_windows": os.name == "nt",
            "is_posix": os.name == "posix",
        }

    # ------------------------------------------------------------------ #
    #  Entorno de Python
    # ------------------------------------------------------------------ #
    def python_info(self) -> Dict[str, Any]:
        """Retorna información del intérprete de Python en uso."""
        return {
            "version": platform.python_version(),
            "implementation": platform.python_implementation(),
            "executable": sys.executable,
            "prefix": sys.prefix,
            "in_virtualenv": sys.prefix != getattr(sys, "base_prefix", sys.prefix),
            "max_unicode": sys.maxunicode,
        }

    # ------------------------------------------------------------------ #
    #  Usuario efectivo del servicio
    # ------------------------------------------------------------------ #
    def service_account_info(self) -> Dict[str, Any]:
        """
        Identifica el usuario (cuenta de servicio) bajo el que corre el proceso.
        Clave para evaluar el principio de mínimo privilegio en un servidor web.
        """
        info: Dict[str, Any] = {
            "username": self._safe_getuser(),
            "pid": os.getpid(),
            "cwd": os.getcwd(),
        }

        # Datos POSIX: UID/GID efectivo y si corre como root (riesgo de privilegios).
        if hasattr(os, "geteuid"):
            euid = os.geteuid()
            info["euid"] = euid
            info["egid"] = os.getegid()
            info["is_root"] = (euid == 0)
            try:
                import pwd  # noqa: WPS433 (import local, sólo POSIX)
                pw = pwd.getpwuid(euid)
                info["home_dir"] = pw.pw_dir
                info["login_shell"] = pw.pw_shell
            except Exception:
                pass
            # Grupos a los que pertenece el usuario efectivo
            if hasattr(os, "getgroups"):
                info["groups"] = list(os.getgroups())
        else:
            # En Windows no existe el concepto de UID/root de la misma forma.
            info["is_root"] = self._windows_is_admin()

        return info

    @staticmethod
    def _safe_getuser() -> str:
        try:
            return getpass.getuser()
        except Exception:
            return os.environ.get("USER") or os.environ.get("USERNAME") or "desconocido"

    @staticmethod
    def _windows_is_admin() -> Optional[bool]:
        """Determina si el proceso tiene privilegios de administrador en Windows."""
        if os.name != "nt":
            return None
        try:
            import ctypes  # noqa: WPS433
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return None

    # ------------------------------------------------------------------ #
    #  Red
    # ------------------------------------------------------------------ #
    def network_info(self) -> Dict[str, Any]:
        """Información básica de red del host (nombre e IP local)."""
        hostname = socket.gethostname()
        local_ip = None
        try:
            local_ip = socket.gethostbyname(hostname)
        except Exception:
            local_ip = None
        return {
            "hostname": hostname,
            "local_ip": local_ip,
        }

    # ------------------------------------------------------------------ #
    #  Recursos
    # ------------------------------------------------------------------ #
    def resource_info(self) -> Dict[str, Any]:
        """Recursos de cómputo disponibles de forma aproximada."""
        info: Dict[str, Any] = {
            "cpu_count_logical": os.cpu_count(),
        }
        # Memoria: disponible en Linux vía /proc/meminfo sin dependencias externas.
        meminfo = self._read_linux_meminfo()
        if meminfo:
            info.update(meminfo)
        return info

    @staticmethod
    def _read_linux_meminfo() -> Optional[Dict[str, int]]:
        path = "/proc/meminfo"
        if not os.path.isfile(path):
            return None
        try:
            data: Dict[str, int] = {}
            with open(path, "r", encoding="utf-8") as fh:
                for line in fh:
                    if line.startswith("MemTotal:"):
                        data["mem_total_kb"] = int(line.split()[1])
                    elif line.startswith("MemAvailable:"):
                        data["mem_available_kb"] = int(line.split()[1])
            return data or None
        except Exception:
            return None

    # ------------------------------------------------------------------ #
    #  Variables de entorno (saneadas)
    # ------------------------------------------------------------------ #
    def environment_variables(self) -> Dict[str, str]:
        """
        Retorna variables de entorno de interés diagnóstico.
        Los valores de variables potencialmente sensibles se enmascaran.
        """
        result: Dict[str, str] = {}
        for key in _SAFE_ENV_VARS:
            if key in os.environ:
                result[key] = self._mask_if_sensitive(key, os.environ[key])
        return result

    def list_sensitive_env_keys(self) -> List[str]:
        """
        Lista (sólo nombres, NUNCA valores) las variables de entorno que parecen
        contener secretos. Útil para auditar fugas de credenciales en el entorno.
        """
        flagged = []
        for key in os.environ:
            upper = key.upper()
            if any(hint in upper for hint in _SENSITIVE_ENV_HINTS):
                flagged.append(key)
        return sorted(flagged)

    @staticmethod
    def _mask_if_sensitive(key: str, value: str) -> str:
        upper = key.upper()
        if any(hint in upper for hint in _SENSITIVE_ENV_HINTS):
            return "***ENMASCARADO***"
        return value

    # ------------------------------------------------------------------ #
    #  Reporte agregado
    # ------------------------------------------------------------------ #
    def full_report(self) -> Dict[str, Any]:
        """Genera el reporte completo de diagnóstico del entorno."""
        return {
            "os": self.os_info(),
            "python": self.python_info(),
            "service_account": self.service_account_info(),
            "network": self.network_info(),
            "resources": self.resource_info(),
            "safe_env_vars": self.environment_variables(),
            "sensitive_env_keys_detected": self.list_sensitive_env_keys(),
        }
