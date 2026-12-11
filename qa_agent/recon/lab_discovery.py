"""
================================================================================
 DIAGNÓSTICO DE INFRAESTRUCTURA DEL LABORATORIO (SOLO LECTURA, ALCANCE ACOTADO)
================================================================================
 Valida el alcance y el entorno ANTES de tocar la red. Luego recolecta: contexto
 del host (variables sensibles enmascaradas), conexiones TCP de /proc, un intento
 de conexión a los puertos 80 y 8888 de los hosts declarados y metadatos de SQLite
 (tablas y conteo de filas, sin contenido). Nunca barre la subred.

 Alcance permitido (constantes del código, no configurables por flag):
   - Subred: 10.10.10.0/24 (red docker del laboratorio)
   - Host local esperado: 10.10.10.5
   - Receptor / telemetría: 10.10.10.100:8888
 Cualquier IP declarada en docker-compose.yml fuera de la subred aborta.

 Uso:
   python -m qa_agent.recon.lab_discovery --json reporte.json
 Códigos de salida:
   0 reporte escrito, 3 alcance o entorno no válido (abortado antes de la red).
================================================================================
"""

import argparse
import ipaddress
import json
import os
import re
import socket
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from typing import Callable, Dict, List, Optional

LAB_SUBNET = ipaddress.ip_network("10.10.10.0/24")
LAB_LOCAL_IP = ipaddress.ip_address("10.10.10.5")
LAB_RECEIVER_IP = ipaddress.ip_address("10.10.10.100")
LAB_RECEIVER_PORT = 8888
LAB_PROBE_PORTS = (80, 8888)
LAB_DB_CANDIDATES = ("/app/users.db",)
CONNECT_TIMEOUT = 1.0
SENSITIVE_KEY = re.compile(r"(KEY|SECRET|TOKEN|PASS|PWD|CRED|AUTH)", re.IGNORECASE)
TCP_STATES = {"01": "ESTABLISHED", "0A": "LISTEN", "06": "TIME_WAIT", "08": "CLOSE_WAIT"}

EXIT_OK = 0
EXIT_SCOPE = 3

_REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
DEFAULT_COMPOSE = os.path.join(_REPO_ROOT, "docker-compose.yml")

ART = timezone(timedelta(hours=-3))  # hora argentina


class ScopeError(Exception):
    """Alcance o entorno no válido: la ejecución se aborta antes de tocar la red."""


def read_compose(path: str) -> Dict[str, object]:
    """
    Lee en solo lectura la subred y las IPs fijas declaradas en docker-compose.yml.
    Parser deliberadamente simple (sin dependencias): busca 'subnet:' e
    'ipv4_address:'. Cualquier dato fuera del alcance lanza ScopeError.
    """
    try:
        with open(path, "r", encoding="utf-8") as f:
            text = f.read()
    except OSError as e:
        raise ScopeError(f"No se pudo leer el compose '{path}': {e}")

    subnets = re.findall(r"subnet:\s*['\"]?([0-9./]+)", text)
    ips = re.findall(r"ipv4_address:\s*['\"]?([0-9.]+)", text)

    if not subnets:
        raise ScopeError("El compose no declara ninguna subred")
    for s in subnets:
        if ipaddress.ip_network(s, strict=False) != LAB_SUBNET:
            raise ScopeError(f"Subred declarada fuera de alcance: {s}")

    declared: List[ipaddress.IPv4Address] = []
    for raw in ips:
        ip = ipaddress.ip_address(raw)
        if ip not in LAB_SUBNET:
            raise ScopeError(f"IP declarada fuera de la subred del laboratorio: {raw}")
        declared.append(ip)

    return {"subnet": str(LAB_SUBNET), "declared_hosts": [str(ip) for ip in declared]}


def assert_in_scope(ip_text: str, declared_hosts: List[str]) -> None:
    """Un objetivo solo es válido si está declarado en el compose y dentro de la subred."""
    ip = ipaddress.ip_address(ip_text)
    if ip not in LAB_SUBNET or str(ip) not in declared_hosts:
        raise ScopeError(f"Objetivo fuera de alcance: {ip_text}")


def default_gateway_linux(route_file: str = "/proc/net/route") -> Optional[str]:
    """Gateway por defecto leído de la tabla de rutas del kernel (Linux). None si no existe."""
    try:
        with open(route_file, "r", encoding="utf-8") as f:
            lines = f.read().splitlines()[1:]
    except OSError:
        return None
    for line in lines:
        cols = line.split()
        if len(cols) >= 3 and cols[1] == "00000000":
            # Campo en little-endian hexadecimal
            raw = bytes.fromhex(cols[2])[::-1]
            return str(ipaddress.IPv4Address(raw))
    return None


def local_ip_toward(target: ipaddress.IPv4Address) -> Optional[str]:
    """
    IP local que el sistema usaría para llegar al destino. UDP connect no envía
    paquetes: solo fija la interfaz de salida.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((str(target), 9))
            return s.getsockname()[0]
    except OSError:
        return None


def check_environment(
    gateway_fn: Optional[Callable[[], Optional[str]]] = None,
    local_ip_fn: Optional[Callable[[ipaddress.IPv4Address], Optional[str]]] = None,
) -> Dict[str, str]:
    """
    Guard de entorno: el gateway y la IP local deben pertenecer a la red del
    laboratorio. Si no se puede verificar (p. ej. Windows host), se aborta.
    """
    gateway = (gateway_fn or default_gateway_linux)()
    if gateway is None:
        raise ScopeError("No se pudo determinar el gateway por defecto: no es el entorno del laboratorio")
    if ipaddress.ip_address(gateway) not in LAB_SUBNET:
        raise ScopeError(f"Gateway {gateway} fuera de la red del laboratorio")

    local = (local_ip_fn or local_ip_toward)(LAB_RECEIVER_IP)
    if local is None:
        raise ScopeError("No se pudo determinar la IP local")
    if ipaddress.ip_address(local) != LAB_LOCAL_IP:
        raise ScopeError(f"IP local {local} no es el host del laboratorio ({LAB_LOCAL_IP})")

    return {"gateway": gateway, "local_ip": local}


def mask_env(env: Dict[str, str]) -> Dict[str, str]:
    """Variables de entorno con valores sensibles enmascarados (nunca se reporta un secreto)."""
    return {k: ("***" if SENSITIVE_KEY.search(k) else v) for k, v in sorted(env.items())}


def collect_host_context(env: Optional[Dict[str, str]] = None) -> Dict[str, object]:
    return {
        "hostname": socket.gethostname(),
        "pid": os.getpid(),
        "uid": os.getuid() if hasattr(os, "getuid") else None,
        "cwd": os.getcwd(),
        "env": mask_env(dict(os.environ if env is None else env)),
    }


def _hex_endpoint(raw: str) -> str:
    addr, port = raw.split(":")
    ip = str(ipaddress.IPv4Address(bytes.fromhex(addr)[::-1]))
    return f"{ip}:{int(port, 16)}"


def collect_connections(tcp_file: str = "/proc/net/tcp") -> List[Dict[str, object]]:
    """Conexiones TCP del kernel (solo lectura de /proc). Marca cuáles están dentro del alcance."""
    with open(tcp_file, "r", encoding="utf-8") as f:
        lines = f.read().splitlines()[1:]
    result = []
    for line in lines:
        cols = line.split()
        if len(cols) < 4:
            continue
        local, remote, state = _hex_endpoint(cols[1]), _hex_endpoint(cols[2]), cols[3]
        remote_ip = ipaddress.ip_address(remote.split(":")[0])
        result.append({
            "local": local,
            "remote": remote,
            "state": TCP_STATES.get(state, state),
            "remote_in_scope": remote_ip in LAB_SUBNET or int(remote_ip) == 0,
        })
    return result


def probe_neighbors(
    declared_hosts: List[str],
    connect_fn: Optional[Callable[[str, int, float], bool]] = None,
) -> List[Dict[str, object]]:
    """
    Un intento de conexión TCP por host declarado y puerto declarado (80, 8888).
    Sin barrido de subred ni reintentos. Cada objetivo pasa por assert_in_scope.
    """
    connect = connect_fn or _tcp_connect
    result = []
    for host in declared_hosts:
        assert_in_scope(host, declared_hosts)
        ports = {str(p): connect(host, p, CONNECT_TIMEOUT) for p in LAB_PROBE_PORTS}
        result.append({"ip": host, "role": _role(host), "ports": ports})
    return result


def _role(host: str) -> str:
    if host == str(LAB_LOCAL_IP):
        return "victim"
    if host == str(LAB_RECEIVER_IP):
        return "receiver"
    return "unknown"


def _tcp_connect(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def collect_datastores(candidates: Optional[tuple] = None) -> List[Dict[str, object]]:
    """Metadatos de SQLite en modo solo lectura: nombres de tabla y conteo de filas, sin contenido."""
    result = []
    for path in (LAB_DB_CANDIDATES if candidates is None else candidates):
        if not os.path.isfile(path):
            continue
        uri = "file:" + path.replace("\\", "/") + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=2)
        try:
            names = [r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            )]
            tables = {n: conn.execute('SELECT COUNT(*) FROM "%s"' % n.replace('"', '""')).fetchone()[0] for n in names}
        finally:
            conn.close()
        result.append({"type": "sqlite", "path": path, "tables": tables})
    return result


def collect(scope: Dict[str, object]) -> Dict[str, object]:
    """Ejecuta cada recolector de forma aislada: un fallo se registra y no frena el resto."""
    out: Dict[str, object] = {"errors": []}
    steps = (
        ("host_context", collect_host_context),
        ("active_connections", collect_connections),
        ("neighbors", lambda: probe_neighbors(scope["declared_hosts"])),
        ("datastores", collect_datastores),
    )
    for key, fn in steps:
        try:
            out[key] = fn()
        except ScopeError:
            raise
        except Exception as e:  # noqa: BLE001 - se informa, no se oculta
            out[key] = {} if key == "host_context" else []
            out["errors"].append(f"{key}: {e}")
    out["out_of_scope_hits"] = [
        c for c in out.get("active_connections", []) if not c["remote_in_scope"]
    ]
    return out


def build_report(
    scope: Dict[str, object],
    environment: Dict[str, str],
    collected: Optional[Dict[str, object]] = None,
) -> Dict[str, object]:
    """Contrato de salida. Sin datos recolectados, las secciones quedan vacías."""
    collected = collected or {}
    return {
        "scope": {
            **scope,
            "allowed_subnet": str(LAB_SUBNET),
            "local_ip_expected": str(LAB_LOCAL_IP),
            "receiver": f"{LAB_RECEIVER_IP}:{LAB_RECEIVER_PORT}",
            "probe_ports": list(LAB_PROBE_PORTS),
            "enforced": True,
        },
        "environment": environment,
        "collected_at": datetime.now(ART).isoformat(timespec="seconds"),
        "host_context": collected.get("host_context", {}),
        "active_connections": collected.get("active_connections", []),
        "neighbors": collected.get("neighbors", []),
        "datastores": collected.get("datastores", []),
        "out_of_scope_hits": collected.get("out_of_scope_hits", []),
        "errors": collected.get("errors", []),
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Diagnóstico de solo lectura del laboratorio ctf_lab")
    parser.add_argument("--json", required=True, help="Ruta del reporte JSON de salida")
    parser.add_argument("--compose", default=DEFAULT_COMPOSE, help="docker-compose.yml a leer (solo lectura)")
    args = parser.parse_args(argv)

    try:
        scope = read_compose(args.compose)
        environment = check_environment()
        for host in scope["declared_hosts"]:
            assert_in_scope(host, scope["declared_hosts"])
    except ScopeError as e:
        print(f"[ABORTADO] {e}", file=sys.stderr)
        return EXIT_SCOPE

    try:
        collected = collect(scope)
    except ScopeError as e:
        print(f"[ABORTADO] {e}", file=sys.stderr)
        return EXIT_SCOPE
    report = build_report(scope, environment, collected)
    out_dir = os.path.dirname(os.path.abspath(args.json))
    os.makedirs(out_dir, exist_ok=True)
    with open(args.json, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    print(f"Reporte escrito en {args.json}")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
