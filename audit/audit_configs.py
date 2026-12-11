#!/usr/bin/env python3
"""
================================================================================
 AUDITORÍA DE SEGURIDAD Y PERMISOS DE CONFIGURACIONES WEB
 (Windows & Linux Cross-Platform)
================================================================================
 Propósito:
   Auditar directorios de aplicaciones web (ej. C:\\inetpub, C:\\xampp, o rutas Linux)
   para inventariar archivos de configuración, inspeccionar permisos de lectura (ACL)
   y detectar cadenas de conexión o credenciales almacenadas en texto plano para
   facilitar su migración a variables de entorno o almacenes seguros.

 Uso:
   python3 audit_configs.py --path "C:\\inetpub"
   python3 audit_configs.py --path "/home/ubuntu/ctf_lab/victim_server" --json report.json --csv report.csv
================================================================================
"""

import os
import sys
import re
import stat
import json
import csv
import argparse
import subprocess
import platform
from datetime import datetime

# Colores ANSI para terminal
class Colors:
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    BOLD = '\033[1m'
    GRAY = '\033[90m'
    RESET = '\033[0m'

# Patrones de archivos de configuración estándar
CONFIG_PATTERNS = [
    r"^web(\..+)?\.config$",
    r"^appsettings(\..+)?\.json$",
    r"^\.env(\..+)?$",
    r"^wp-config\.php$",
    r"^config\.php$",
    r"^configuration\.php$",
    r"^database\.php$",
    r"^settings\.php$",
    r"^.*\.ini$",
    r"^.*\.conf$",
    r"^connections\.json$",
    r"^secrets\.json$",
    r"^.*\.db$",
    r"^.*\.sqlite3?$"
]

# Expresiones regulares para detectar credenciales y cadenas de conexión
SECRET_PATTERNS = {
    "ConnectionString": re.compile(
        r"(connectionstring|Data Source\s*=|Server\s*=.*Database\s*=|mongodb(\+srv)?://|postgres://|mysql://|Data Source\s*=\s*/)",
        re.IGNORECASE
    ),
    "DatabasePassword": re.compile(
        r"(db_pass|db_password|database_password|pwd\s*=|password\s*=|app_key|secret_key)",
        re.IGNORECASE
    ),
    "ApiKeyOrToken": re.compile(
        r"(api[_-]?key|access[_-]?token|bearer\s+[a-zA-Z0-9_\-\.]+|auth[_-]?token|private[_-]?key)",
        re.IGNORECASE
    ),
    "AspNetXmlConfig": re.compile(
        r"(<add\s+key=['\"][^'\"]*password[^'\"]*['\"]\s+value=['\"][^'\"]+['\"]|<connectionStrings>)",
        re.IGNORECASE
    )
}

# Identidades de Windows consideradas de riesgo si tienen permisos de lectura no controlados
RISKY_WINDOWS_IDENTITIES = [
    "Everyone", "Todos", "BUILTIN\\Users", "Usuarios",
    "NT AUTHORITY\\Authenticated Users", "Usuarios autenticados", "BUILTIN\\Guests"
]


def is_config_file(filename: str) -> bool:
    """Verifica si el nombre de archivo coincide con un archivo de configuración conocido."""
    for pattern in CONFIG_PATTERNS:
        if re.match(pattern, filename, re.IGNORECASE):
            return True
    return False


def get_file_permissions_windows(file_path: str):
    """
    Obtiene los permisos ACL de un archivo en Windows utilizando el comando nativo icacls.
    Retorna una tupla (lectores, permisos_excesivos, propietario).
    """
    readers = []
    excessive_permissions = []
    owner = "Unknown"

    try:
        # Intentar obtener propietario y ACL con icacls
        result = subprocess.run(
            ["icacls", file_path],
            capture_output=True,
            text=True,
            timeout=5
        )
        if result.returncode == 0:
            lines = result.stdout.strip().splitlines()
            for line in lines:
                line = line.strip()
                if not line or file_path in line and ":" not in line.replace(file_path, ""):
                    continue
                # icacls entrega líneas con formato: NT AUTHORITY\SYSTEM:(F) o BUILTIN\Users:(R)
                match = re.search(r"([^\:]+)\:(.+)", line)
                if match:
                    identity = match.group(1).strip()
                    rights = match.group(2).strip()
                    readers.append(f"{identity} [{rights}]")

                    # Evaluar si la identidad es de acceso general
                    for risky in RISKY_WINDOWS_IDENTITIES:
                        if risky.lower() in identity.lower():
                            excessive_permissions.append(f"{identity} ({rights})")
    except Exception as e:
        readers.append(f"AclError: {e}")

    return readers, excessive_permissions, owner


def get_file_permissions_posix(file_path: str):
    """
    Obtiene los permisos POSIX en sistemas tipo Unix/Linux.
    Retorna (lectores, permisos_excesivos, propietario).
    """
    readers = []
    excessive_permissions = []
    owner = "Unknown"

    try:
        st = os.stat(file_path)
        mode = st.st_mode
        octal_perm = oct(stat.S_IMODE(mode))

        # Intentar resolver usuario y grupo
        try:
            import pwd
            import grp
            owner_name = pwd.getpwuid(st.st_uid).pw_name
            group_name = grp.getgrgid(st.st_gid).gr_name
        except ImportError:
            owner_name = str(st.st_uid)
            group_name = str(st.st_gid)

        owner = f"{owner_name}:{group_name}"

        # Permisos del propietario
        owner_read = bool(mode & stat.S_IRUSR)
        group_read = bool(mode & stat.S_IRGRP)
        world_read = bool(mode & stat.S_IROTH)

        readers.append(f"Owner ({owner_name}): {'Read' if owner_read else 'No-Read'}")
        readers.append(f"Group ({group_name}): {'Read' if group_read else 'No-Read'}")
        readers.append(f"World/Others: {'Read' if world_read else 'No-Read'} [Perms: {octal_perm}]")

        # Riesgo: otros/world tienen lectura sobre archivos de configuración con credenciales
        if world_read:
            excessive_permissions.append(f"World-Readable ({octal_perm}) - Cualquier usuario local puede leerlo")
        elif group_read and group_name not in ["www-data", "root", "nginx", "apache"]:
            excessive_permissions.append(f"Group-Readable por '{group_name}'")

    except Exception as e:
        readers.append(f"StatError: {e}")

    return readers, excessive_permissions, owner


def get_file_permissions(file_path: str):
    """Detecta el sistema operativo y delega a la función correspondiente."""
    if platform.system() == "Windows":
        return get_file_permissions_windows(file_path)
    else:
        return get_file_permissions_posix(file_path)


def scan_file_for_secrets(file_path: str):
    """
    Analiza el contenido del archivo en busca de patrones de credenciales
    sin volcar los secretos en texto plano.
    """
    detected_categories = []
    matched_lines = []

    # Omitir análisis de texto para archivos binarios (ej. bases de datos sqlite)
    if file_path.endswith((".db", ".sqlite", ".sqlite3")):
        return ["DatabaseFile (SQLite)"], ["Archivo de base de datos local que puede contener tablas de credenciales"]

    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            for idx, line in enumerate(f, start=1):
                clean_line = line.strip()
                if not clean_line or clean_line.startswith(("#", "//", "/*", "*", ";")):
                    continue

                for cat, regex in SECRET_PATTERNS.items():
                    if regex.search(clean_line):
                        if cat not in detected_categories:
                            detected_categories.append(cat)
                        matched_lines.append(f"L{idx}: {cat}")
    except Exception as e:
        detected_categories.append(f"ReadError: {e}")

    return detected_categories, matched_lines


def audit_directory(base_path: str):
    """Recorre el árbol de directorios y audita todos los archivos de configuración."""
    results = []

    print(f"{Colors.HEADER}=================================================================={Colors.RESET}")
    print(f"{Colors.BOLD} [AUDITORÍA DE CONFIGURACIONES Y CREDENCIALES EN SERVIDOR]{Colors.RESET}")
    print(f"{Colors.GRAY} Fecha: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f" Sistema Operativo: {platform.system()} {platform.release()}")
    print(f" Ruta Base Inspeccionada: {os.path.abspath(base_path)}{Colors.RESET}")
    print(f"{Colors.HEADER}=================================================================={Colors.RESET}\n")

    if not os.path.exists(base_path):
        print(f"{Colors.RED}[!] Error: La ruta '{base_path}' no existe o no es accesible.{Colors.RESET}")
        return results

    matching_files = []
    for root, dirs, files in os.walk(base_path):
        # Excluir directorios comunes que no corresponden a configs de producción
        dirs[:] = [d for d in dirs if d not in [".git", "node_modules", "vendor", "__pycache__", ".vs", "obj", "bin"]]
        for f in files:
            if is_config_file(f):
                matching_files.append(os.path.join(root, f))

    print(f"[*] Archivos de configuración identificados: {len(matching_files)}")

    for file_path in matching_files:
        rel_path = os.path.relpath(file_path, base_path)
        categories, details = scan_file_for_secrets(file_path)
        readers, excessive, owner = get_file_permissions(file_path)

        has_secrets = len(categories) > 0 and not any("ReadError" in c for c in categories)
        has_broad_acl = len(excessive) > 0

        # Clasificación de riesgo
        if has_secrets and has_broad_acl:
            risk = "CRÍTICO"
            color = Colors.RED
            recommendation = (
                "Acción urgente: El archivo contiene credenciales o cadenas de conexión y es legible por identidades amplias. "
                "Restringir permisos de lectura a la cuenta de servicio específica y migrar credenciales a Variables de Entorno o Key Vault."
            )
        elif has_secrets and not has_broad_acl:
            risk = "MEDIO"
            color = Colors.YELLOW
            recommendation = (
                "El archivo contiene secretos pero los permisos están restringidos. Se recomienda extraer credenciales "
                "fuera del archivo de configuración (usar variables de entorno del pool de aplicaciones)."
            )
        elif not has_secrets and has_broad_acl:
            risk = "BAJO"
            color = Colors.CYAN
            recommendation = (
                "Permisos amplios en archivo de configuración. Limitar lectura únicamente a Administradores y a la cuenta del servicio web."
            )
        else:
            risk = "INFO"
            color = Colors.GREEN
            recommendation = "Configuración adecuada. No se detectaron secretos en texto plano y los permisos son restrictivos."

        record = {
            "archivo": file_path,
            "ruta_relativa": rel_path,
            "propietario": owner,
            "contiene_secretos": has_secrets,
            "patrones_detectados": "; ".join(categories) if categories else "Ninguno",
            "permisos_excesivos": "; ".join(excessive) if excessive else "No detectados",
            "lectores_registrados": " | ".join(readers),
            "nivel_riesgo": risk,
            "recomendacion": recommendation
        }
        results.append(record)

        print(f"{color}[{risk}] {rel_path}{Colors.RESET}")
        if has_secrets:
            print(f"   {Colors.YELLOW}↳ Secretos/Patrones: {', '.join(categories)}{Colors.RESET}")
        if has_broad_acl:
            print(f"   {Colors.RED}↳ Acceso Excesivo: {', '.join(excessive)}{Colors.RESET}")
        print(f"   {Colors.GRAY}↳ Lectores: {', '.join(readers[:2])}...{Colors.RESET}")

    # Resumen
    crit_count = sum(1 for r in results if r["nivel_riesgo"] == "CRÍTICO")
    med_count  = sum(1 for r in results if r["nivel_riesgo"] == "MEDIO")
    low_count  = sum(1 for r in results if r["nivel_riesgo"] == "BAJO")
    info_count = sum(1 for r in results if r["nivel_riesgo"] == "INFO")

    print(f"\n{Colors.HEADER}=================================================================={Colors.RESET}")
    print(f"{Colors.BOLD} RESUMEN DE LA AUDITORÍA{Colors.RESET}")
    print(f"{Colors.HEADER}=================================================================={Colors.RESET}")
    print(f" Total archivos auditados: {len(results)}")
    print(f" Hallazgos Críticos:  {Colors.RED if crit_count > 0 else Colors.GREEN}{crit_count}{Colors.RESET}")
    print(f" Hallazgos Medios:    {Colors.YELLOW if med_count > 0 else Colors.GREEN}{med_count}{Colors.RESET}")
    print(f" Hallazgos Bajos:     {Colors.CYAN}{low_count}{Colors.RESET}")
    print(f" Informativos/OK:     {Colors.GREEN}{info_count}{Colors.RESET}")

    return results


def main():
    parser = argparse.ArgumentParser(
        description="Auditor de postura de seguridad y permisos de archivos de configuración web."
    )
    parser.add_argument(
        "--path", "-p",
        default=".",
        help="Ruta base de aplicaciones web a inspeccionar (ej: C:\\inetpub, /var/www, ./victim_server)"
    )
    parser.add_argument(
        "--json", "-j",
        help="Ruta para exportar los resultados a un archivo JSON"
    )
    parser.add_argument(
        "--csv", "-c",
        help="Ruta para exportar los resultados a un archivo CSV"
    )

    args = parser.parse_args()

    results = audit_directory(args.path)

    if args.json:
        try:
            with open(args.json, "w", encoding="utf-8") as f:
                json.dump(results, f, indent=2, ensure_ascii=False)
            print(f"\n{Colors.GREEN}[+] Reporte JSON generado en: {args.json}{Colors.RESET}")
        except Exception as e:
            print(f"{Colors.RED}[!] Error exportando JSON: {e}{Colors.RESET}")

    if args.csv and results:
        try:
            keys = results[0].keys()
            with open(args.csv, "w", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(f, fieldnames=keys)
                writer.writeheader()
                writer.writerows(results)
            print(f"{Colors.GREEN}[+] Reporte CSV generado en: {args.csv}{Colors.RESET}")
        except Exception as e:
            print(f"{Colors.RED}[!] Error exportando CSV: {e}{Colors.RESET}")


if __name__ == "__main__":
    main()
