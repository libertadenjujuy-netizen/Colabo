"""
================================================================================
 MÓDULO 4: DIAGNÓSTICO DEL ENTORNO LOCAL
================================================================================
 Exporta los inspectores de entorno READ-ONLY:
 - SystemInspector    : SO, Python, usuario del servicio, red y recursos
 - ToolChecker        : disponibilidad de herramientas del host
 - PrivilegeChecker   : privilegios del proceso y permisos de archivos
"""

from .system_info import SystemInspector
from .tool_checker import ToolChecker, ToolReport, TOOL_CATALOG
from .privilege_checker import PrivilegeChecker, PathPermissionFinding

__all__ = [
    "SystemInspector",
    "ToolChecker",
    "ToolReport",
    "TOOL_CATALOG",
    "PrivilegeChecker",
    "PathPermissionFinding",
]
