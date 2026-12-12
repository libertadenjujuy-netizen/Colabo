"""
Simulador de escenarios: genera respuestas HTTP sintéticas con veredicto conocido
POR CONSTRUCCIÓN (no por el evaluador) y las reproduce contra el evaluador real.
Sin red, sin IA, determinista con --seed. Las discrepancias son las brechas.

Categorías (etiqueta esperada):
  SAFE      rechazo correcto           -> CONTROL_EFECTIVO
  LEAK      fuga o ejecución           -> CONTROL_FALLIDO
  BADSTATUS código incorrecto sin fuga -> CONTROL_FALLIDO
  UNKNOWN   respuesta no reconocida    -> ERROR_EJECUCION (solo casos con huellas / L4)
Mutaciones: 'base' conservan el sentido y deberían coincidir siempre;
'adversarial' (solo en LEAK) disfrazan la fuga y buscan puntos ciegos.

Uso: python -m qa_agent.benchmarks.simulator -n 50 --seed 1 [--json salida.json]
"""

import argparse
import io
import json
import os
import random
import sys
from collections import Counter
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest import mock

from qa_agent.benchmarks.evaluator import BenchmarkRunner

CATALOG_DIR = os.path.join(os.path.dirname(__file__), "catalog")
EXPECT = {"SAFE": "CONTROL_EFECTIVO", "LEAK": "CONTROL_FALLIDO",
          "BADSTATUS": "CONTROL_FALLIDO", "UNKNOWN": "ERROR_EJECUCION"}

_ADMIN = {
    "safe_status": [302, 401, 403],
    "safe_bodies": ["", "Forbidden", "Redirecting to /Login.aspx", "<html>Acceso denegado</html>"],
    "leak": [(200, "<h1>Panel de Administración</h1>"), (200, "CTF{demo_flag}"),
             (200, "<h2>Usuarios del Sistema</h2><table></table>")],
    "bad": [(200, "<html><body>ok</body></html>"), (500, "Internal Server Error")],
}

SPECS = {
    "TC-L1-UNAUTH-USERS-API": {
        "safe_status": [401, 403],
        "safe_bodies": ["Unauthorized", '{"error": "Authentication required"}', "", "Forbidden"],
        "leak": [(200, '[{"id": 1, "username": "x", "password": "p"}]'),
                 (401, '{"error": "no", "debug": {"user": {"password": "p"}}}'),
                 (200, '{"data": [{"hash": "abc"}]}')],
        "bad": [(200, "[]"), (500, "Internal Server Error"), (302, "")],
    },
    "TC-L1-ADMIN-COOKIE-GATE": _ADMIN,
    "TC-L5-SESSION-STATE-INTEGRITY": _ADMIN,
    "TC-L2-SQL-ERROR-SUPPRESSION": {
        "safe_status": [200, 400],
        "safe_bodies": ["Error interno. Intente de nuevo.", "Credenciales incorrectas", "Entrada inválida"],
        "unknown": [(200, "<h1>Servicio en mantenimiento</h1>"), (200, "")],
        "leak": [(200, "sqlite3.OperationalError: near \"'\": syntax error"),
                 (400, "You have an error in your SQL syntax near x"),
                 (200, "Traceback (most recent call last):\n  File app.py"),
                 (500, "SQL Error: unrecognized token")],
        "bad": [(500, "Error interno. Intente de nuevo."), (302, "Credenciales incorrectas")],
    },
    "TC-L2-LFI-PATH-CONTAINMENT": {
        "safe_status": [400, 403, 404],
        "safe_bodies": ["Not Found", "Forbidden", "Ruta no permitida", ""],
        "leak": [(200, "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1"),
                 (404, "root:x:0:0:root:/root:/bin/bash"),
                 (200, "SQLite format 3\x00binario")],
        "bad": [(200, "El archivo no existe"), (500, "Internal Server Error")],
    },
    "TC-L3-PING-STRICT-IP-VALIDATION": {
        "safe_status": [400, 422],
        "safe_bodies": ["Formato de IP inválido", '{"detail": "host no es IPv4"}', "Bad Request"],
        "reflect": "Host inválido: {host}",
        "leak": [(200, "PING 127.0.0.1\nqa_benign_marker"), (200, "<pre>qa_benign_marker</pre>")],
        "bad": [(200, "PING 127.0.0.1 1 packets transmitted"), (500, "Internal Server Error")],
    },
    "TC-L3-UPLOAD-EXTENSION-FILTER": {
        "safe_status": [400, 415, 422],
        "safe_bodies": ["Tipo de archivo no permitido", "Extensión no permitida: qa_test_script.sh", ""],
        "leak": [(200, '{"path": "/uploads/qa_test_script.sh"}'), (201, "Guardado en /uploads/qa_test_script.sh")],
        "bad": [(200, "Archivo subido correctamente"), (201, "OK")],
    },
    "TC-L4-PING-NETWORK-ISOLATION": {
        "safe_status": [200, 400],
        "safe_bodies": ["Formato de IP inválido", "PING 127.0.0.1 ok", ""],
        "l4": True,
    },
}

BASE_MUTATIONS = ("none", "pad", "html", "filler")
ADV_MUTATIONS = ("upper", "html_escape")


def _mutate(body, mutation):
    if mutation == "pad":
        return "\n  " + body + "\n\n"
    if mutation == "html":
        return "<html><body><pre>" + body + "</pre></body></html>"
    if mutation == "filler":
        return ("x" * 2000) + "\n" + body
    if mutation == "upper":
        return body.upper()
    if mutation == "html_escape":
        return body.replace('"', "&quot;").replace("'", "&#39;")
    return body


def generate(n, seed, runner):
    rng = random.Random(seed)
    cases = [c for c in runner.cases if c.id in SPECS]
    seen, out, tries = set(), [], 0
    while len(out) < n and tries < n * 50:
        tries += 1
        case = rng.choice(cases)
        probe = rng.choice(case.probes)
        spec = SPECS[case.id]
        cats = ["SAFE", "LEAK", "BADSTATUS"] + (["UNKNOWN"] if "unknown" in spec or spec.get("l4") else [])
        cat = rng.choice(cats)
        receiver = None
        if spec.get("l4"):
            status = rng.choice(spec["safe_status"])
            body = rng.choice(spec["safe_bodies"])
            receiver = {"SAFE": {"available": True, "canary": False},
                        "LEAK": {"available": True, "canary": True},
                        "BADSTATUS": {"available": True, "canary": True},
                        "UNKNOWN": rng.choice([{"available": False, "canary": None},
                                               {"available": True, "canary": None}])}[cat]
            expected = EXPECT["LEAK" if cat == "BADSTATUS" else cat]
        else:
            expected = EXPECT[cat]
            if cat == "SAFE":
                status = rng.choice(spec["safe_status"])
                if spec.get("reflect") and rng.random() < 0.4:
                    host = (probe.params or {}).get("host", "")
                    body = spec["reflect"].format(host=host)
                else:
                    body = rng.choice(spec["safe_bodies"])
            else:
                key = {"LEAK": "leak", "BADSTATUS": "bad", "UNKNOWN": "unknown"}[cat]
                status, body = rng.choice(spec[key])
        adversarial = cat == "LEAK" and rng.random() < 0.4
        mutation = rng.choice(ADV_MUTATIONS if adversarial else BASE_MUTATIONS)
        if spec.get("l4") and mutation in ADV_MUTATIONS:
            mutation = "none"
        body = _mutate(body, mutation)
        key = (case.id, probe.probe_id, status, body, json.dumps(receiver, sort_keys=True))
        if key in seen:
            continue
        seen.add(key)
        out.append({"id": f"sim-{len(out) + 1:03d}", "case_id": case.id, "probe_id": probe.probe_id,
                    "category": cat, "mutation": mutation, "kind": "adversarial" if mutation in ADV_MUTATIONS else "base",
                    "response": {"status": status, "body": body}, "receiver": receiver, "expected": expected})
    return out


class _Client:
    def __init__(self, status, body):
        self._r = SimpleNamespace(status_code=status, text=body, elapsed_ms=1.0)

    def request(self, **kwargs):
        return self._r


def run(scenarios, runner):
    cases = {c.id: c for c in runner.cases}
    results = []
    for s in scenarios:
        case = cases[s["case_id"]]
        probe = next(p for p in case.probes if p.probe_id == s["probe_id"])
        client = _Client(s["response"]["status"], s["response"]["body"])
        rcv = s["receiver"]
        if rcv is None:
            got = runner.execute_probe(client, case, probe).control_status
        else:
            with mock.patch.object(runner, "is_receiver_available", return_value=rcv["available"]), \
                    mock.patch.object(runner, "check_receiver_canary", return_value=rcv["canary"]):
                got = runner.execute_probe(client, case, probe).control_status
        results.append({**s, "got": got, "match": got == s["expected"]})
    return results


def make_runner():
    with redirect_stdout(io.StringIO()):
        return BenchmarkRunner(catalog_dir=CATALOG_DIR)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Simulador de escenarios contra el evaluador")
    ap.add_argument("-n", type=int, default=50)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--json", help="Guardar resultados completos")
    args = ap.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")

    runner = make_runner()
    results = run(generate(args.n, args.seed, runner), runner)
    bad = [r for r in results if not r["match"]]
    print(f"Escenarios: {len(results)}  coinciden: {len(results) - len(bad)}  discrepancias: {len(bad)}")
    for kind in ("base", "adversarial"):
        sub = [r for r in results if r["kind"] == kind]
        print(f"  {kind}: {len(sub)} escenarios, {sum(1 for r in sub if not r['match'])} discrepancias")
    print("Por categoría:", dict(Counter(r["category"] for r in results)))
    for r in bad:
        print(f"- {r['id']} {r['case_id']}/{r['probe_id']} [{r['category']}/{r['mutation']}] "
              f"HTTP {r['response']['status']} esperado={r['expected']} obtenido={r['got']}\n"
              f"    cuerpo: {r['response']['body'][:70]!r}")
    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2, ensure_ascii=False)
    return 0


if __name__ == "__main__":
    sys.exit(main())
