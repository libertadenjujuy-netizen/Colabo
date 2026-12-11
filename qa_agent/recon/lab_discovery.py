"""
================================================================================
 DIAGNÓSTICO DE INFRAESTRUCTURA DEL LABORATORIO (SOLO LECTURA, ALCANCE ACOTADO)
================================================================================
 Esqueleto con candados de alcance. Este paso NO realiza verificaciones de red:
 solo lee la configuración declarada, valida el entorno y escribe el reporte.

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
import sys
from datetime import datetime, timedelta, timezone
from typing import Callable, Dict, List, Optional

LAB_SUBNET = ipaddress.ip_network("10.10.10.0/24")
LAB_LOCAL_IP = ipaddress.ip_address("10.10.10.5")
LAB_RECEIVER_IP = ipaddress.ip_address("10.10.10.100")
LAB_RECEIVER_PORT = 8888
LAB_PROBE_PORTS = (80, 8888)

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
    gateway_fn: Callable[[], Optional[str]] = default_gateway_linux,
    local_ip_fn: Callable[[ipaddress.IPv4Address], Optional[str]] = local_ip_toward,
) -> Dict[str, str]:
    """
    Guard de entorno: el gateway y la IP local deben pertenecer a la red del
    laboratorio. Si no se puede verificar (p. ej. Windows host), se aborta.
    """
    gateway = gateway_fn()
    if gateway is None:
        raise ScopeError("No se pudo determinar el gateway por defecto: no es el entorno del laboratorio")
    if ipaddress.ip_address(gateway) not in LAB_SUBNET:
        raise ScopeError(f"Gateway {gateway} fuera de la red del laboratorio")

    local = local_ip_fn(LAB_RECEIVER_IP)
    if local is None:
        raise ScopeError("No se pudo determinar la IP local")
    if ipaddress.ip_address(local) != LAB_LOCAL_IP:
        raise ScopeError(f"IP local {local} no es el host del laboratorio ({LAB_LOCAL_IP})")

    return {"gateway": gateway, "local_ip": local}


def build_report(scope: Dict[str, object], environment: Dict[str, str]) -> Dict[str, object]:
    """Contrato de salida. Las secciones de recolección quedan vacías hasta el próximo paso."""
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
        "host_context": {},
        "active_connections": [],
        "neighbors": [],
        "datastores": [],
        "out_of_scope_hits": [],
        "errors": [],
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

    report = build_report(scope, environment)
    out_dir = os.path.dirname(os.path.abspath(args.json))
    os.makedirs(out_dir, exist_ok=True)
    with open(args.json, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    print(f"Reporte escrito en {args.json}")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
