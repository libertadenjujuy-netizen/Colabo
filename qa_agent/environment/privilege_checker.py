"""
================================================================================
 MÓDULO 4C: VERIFICADOR DE PRIVILEGIOS Y PERMISOS DE ARCHIVOS
================================================================================
 Auditoría READ-ONLY de la postura de permisos del entorno local:
 - Permisos efectivos del proceso sobre rutas concretas (lectura/escritura/exec)
 - Análisis de bits de permiso POSIX y detección de archivos world-writable/readable
 - Detección de rutas sensibles del laboratorio accesibles de forma insegura
 - Evaluación del principio de mínimo privilegio (¿corre como root/admin?)

 NOTA: Este módulo sólo INSPECCIONA permisos; nunca los modifica.
================================================================================
"""

import os
import stat
from typing import Any, Dict, List, Optional


class PathPermissionFinding:
    """Hallazgo sobre los permisos de una ruta del sistema de archivos."""

    def __init__(self, path: str, severity: str, issue: str,
                 mode_octal: str, recommendation: str):
        self.path = path
        self.severity = severity  # CRÍTICO, ALTO, MEDIO, BAJO, INFO
        self.issue = issue
        self.mode_octal = mode_octal
        self.recommendation = recommendation

    def to_dict(self) -> Dict[str, Any]:
        return {
            "path": self.path,
            "severity": self.severity,
            "issue": self.issue,
            "mode_octal": self.mode_octal,
            "recommendation": self.recommendation,
        }


class PrivilegeChecker:
    """
    Evalúa privilegios del proceso y permisos de archivos de forma segura.
    """

    # ------------------------------------------------------------------ #
    #  Privilegios del proceso
    # ------------------------------------------------------------------ #
    def process_privileges(self) -> Dict[str, Any]:
        """Determina el nivel de privilegios del proceso actual."""
        info: Dict[str, Any] = {"platform": os.name}

        if hasattr(os, "geteuid"):
            euid = os.geteuid()
            info["euid"] = euid
            info["is_root"] = (euid == 0)
            info["privilege_level"] = "root/superusuario" if euid == 0 else "usuario sin privilegios"
            if euid == 0:
                info["warning"] = (
                    "El proceso corre como root. Un servicio web NO debería ejecutarse "
                    "con el usuario root (viola el principio de mínimo privilegio)."
                )
        else:
            is_admin = self._windows_is_admin()
            info["is_admin"] = is_admin
            info["privilege_level"] = (
                "administrador" if is_admin else "usuario estándar"
                if is_admin is not None else "indeterminado"
            )
        return info

    @staticmethod
    def _windows_is_admin() -> Optional[bool]:
        if os.name != "nt":
            return None
        try:
            import ctypes  # noqa: WPS433
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return None

    # ------------------------------------------------------------------ #
    #  Permisos efectivos sobre una ruta
    # ------------------------------------------------------------------ #
    def effective_access(self, path: str) -> Dict[str, Any]:
        """
        Comprueba qué puede hacer el proceso actual sobre una ruta:
        existencia, lectura, escritura y ejecución.
        """
        return {
            "path": path,
            "exists": os.path.exists(path),
            "can_read": os.access(path, os.R_OK),
            "can_write": os.access(path, os.W_OK),
            "can_execute": os.access(path, os.X_OK),
            "is_dir": os.path.isdir(path),
            "is_file": os.path.isfile(path),
            "is_symlink": os.path.islink(path),
        }

    # ------------------------------------------------------------------ #
    #  Análisis de bits de permiso POSIX
    # ------------------------------------------------------------------ #
    def analyze_path(self, path: str) -> List[PathPermissionFinding]:
        """
        Analiza los bits de permiso POSIX de una ruta y reporta configuraciones
        inseguras (world-writable, world-readable en archivos sensibles, SUID/SGID).
        """
        findings: List[PathPermissionFinding] = []

        if not os.path.exists(path):
            return findings

        try:
            st = os.stat(path)
        except OSError:
            return findings

        mode = st.st_mode
        perm_bits = stat.S_IMODE(mode)
        octal = oct(perm_bits)

        # En Windows los bits POSIX no son significativos; se omite el análisis fino.
        if os.name == "nt":
            return findings

        is_sensitive = self._is_sensitive_file(path)

        # World-writable: cualquier usuario del sistema puede modificar el archivo.
        if perm_bits & stat.S_IWOTH:
            findings.append(PathPermissionFinding(
                path=path,
                severity="CRÍTICO",
                issue="Archivo o directorio modificable por cualquier usuario (world-writable).",
                mode_octal=octal,
                recommendation="Retirar el permiso de escritura a 'otros' (ej: chmod o-w).",
            ))

        # World-readable sobre un archivo sensible (ej: base de datos, config con secretos).
        if (perm_bits & stat.S_IROTH) and is_sensitive:
            findings.append(PathPermissionFinding(
                path=path,
                severity="ALTO",
                issue="Archivo sensible legible por cualquier usuario (world-readable).",
                mode_octal=octal,
                recommendation="Restringir la lectura sólo al propietario/servicio (ej: chmod 600).",
            ))

        # Bits SUID / SGID: pueden permitir escalada de privilegios.
        if perm_bits & stat.S_ISUID:
            findings.append(PathPermissionFinding(
                path=path,
                severity="ALTO",
                issue="Bit SUID activo: el binario se ejecuta con los privilegios del propietario.",
                mode_octal=octal,
                recommendation="Verificar que el bit SUID sea estrictamente necesario; de lo contrario, retirarlo.",
            ))
        if perm_bits & stat.S_ISGID:
            findings.append(PathPermissionFinding(
                path=path,
                severity="MEDIO",
                issue="Bit SGID activo sobre la ruta.",
                mode_octal=octal,
                recommendation="Confirmar la necesidad del bit SGID para la operación del servicio.",
            ))

        return findings

    @staticmethod
    def _is_sensitive_file(path: str) -> bool:
        """Heurística: identifica archivos que no deberían ser legibles por todos."""
        sensitive_names = (
            ".db", ".sqlite", ".sqlite3",
            "web.config", "appsettings.json", ".env",
            "wp-config.php", ".pem", ".key", "id_rsa",
            "credentials", "secrets",
        )
        lower = os.path.basename(path).lower()
        return any(lower.endswith(ext) or ext in lower for ext in sensitive_names)

    # ------------------------------------------------------------------ #
    #  Auditoría de un conjunto de rutas del laboratorio
    # ------------------------------------------------------------------ #
    def audit_paths(self, paths: List[str]) -> Dict[str, Any]:
        """
        Audita una lista de rutas y consolida accesos efectivos + hallazgos de permisos.
        """
        access_map: Dict[str, Any] = {}
        all_findings: List[Dict[str, Any]] = []

        for path in paths:
            access_map[path] = self.effective_access(path)
            for finding in self.analyze_path(path):
                all_findings.append(finding.to_dict())

        # Ordenar hallazgos por severidad
        severity_rank = {"CRÍTICO": 0, "ALTO": 1, "MEDIO": 2, "BAJO": 3, "INFO": 4}
        all_findings.sort(key=lambda f: severity_rank.get(f["severity"], 99))

        return {
            "process_privileges": self.process_privileges(),
            "access_map": access_map,
            "permission_findings": all_findings,
            "findings_count": len(all_findings),
        }
