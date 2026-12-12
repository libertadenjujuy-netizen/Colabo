"""
Batería de ~50 casos (catalog_extended): grupo A contra el lab real y grupo B
contra el servidor de pruebas local. Repite N veces, compara con expected.json
y escribe reportes JSON y Markdown. Solo 127.0.0.1 y red del lab.

Uso: PYTHONPATH=. python -m qa_agent.benchmarks.run_battery [--reps 3] [--out DIR]
"""
import argparse, json, os, statistics, sys, tempfile, time

from qa_agent.benchmarks.evaluator import BenchmarkRunner
from qa_agent.tests.fixture_server import FixtureServer

HERE = os.path.dirname(os.path.abspath(__file__))
CAT = os.path.join(HERE, "catalog_extended")


def run_once(catalog, base, receiver, callback):
    r = BenchmarkRunner(base_url=base, receiver_url=receiver, catalog_dir=catalog, callback_url=callback)
    t0 = time.time()
    s = r.run()
    fd, p = tempfile.mkstemp(suffix=".json"); os.close(fd)
    s.export_json(p)
    d = json.load(open(p, encoding="utf-8")); os.unlink(p)
    d["wall_s"] = round(time.time() - t0, 2)
    d["load_errors"] = list(r.load_errors)
    return d


def pct(v, q):
    v = sorted(v)
    return v[min(len(v) - 1, int(round(q * (len(v) - 1))))] if v else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--reps", type=int, default=3)
    ap.add_argument("--lab-url", default="http://localhost:8080")
    ap.add_argument("--lab-receiver", default="http://localhost:8888")
    ap.add_argument("--lab-callback", default="http://10.10.10.100:8888")
    ap.add_argument("--out", default=os.path.join(HERE, "reportes"))
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    exp = json.load(open(os.path.join(CAT, "expected.json"), encoding="utf-8"))
    runs = {"lab": [], "fixture": []}
    with FixtureServer() as fx:
        for i in range(a.reps):
            runs["lab"].append(run_once(os.path.join(CAT, "lab"), a.lab_url, a.lab_receiver, a.lab_callback))
            runs["fixture"].append(run_once(os.path.join(CAT, "fixture"), fx.url, fx.url, fx.url))
        # receptor caído: casos L4 del fixture con receptor inexistente
        down = BenchmarkRunner(base_url=fx.url, receiver_url="http://127.0.0.1:9", catalog_dir=os.path.join(CAT, "fixture"),
                               callback_url=fx.url)
        sd = down.run(levels=[4])
        recv_down = [(r.case_id, r.overall_status) for r in sd.results]

    cases = {}
    for grp, lst in runs.items():
        for n, d in enumerate(lst):
            for r in d["results"]:
                c = cases.setdefault(r["case_id"], {"grupo": grp, "nivel": r["validation_level"], "esperado": exp.get(r["case_id"]),
                                                    "veredictos": [], "ms": [], "status": [], "evidencia": r["summary_evidence"]})
                c["veredictos"].append(r["overall_status"])
                c["status"].append([x["http_status"] for x in r["attempts"]])
                c["ms"] += [x["elapsed_ms"] for x in r["attempts"] if x["elapsed_ms"] is not None]
    defs = {}
    for g in ("lab", "fixture"):
        for fn in os.listdir(os.path.join(CAT, g)):
            cd = json.load(open(os.path.join(CAT, g, fn), encoding="utf-8")); defs[cd["id"]] = cd
    full = []
    for g, lst in runs.items():
        for n, d in enumerate(lst):
            for r in d["results"]:
                cases[r["case_id"]].setdefault("reps", []).append(r)
    for k, c in sorted(cases.items(), key=lambda kv: (kv[1]["nivel"], kv[0])):
        c["definicion"] = defs[k]
        full.append(dict(id=k, **c))
    json.dump(full, open(os.path.join(a.out, "bateria50_completa.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    M = ["# Batería de 50 casos: datos completos por test", ""]
    for i, c in enumerate(full, 1):
        df = c["definicion"]; cr = df["qa_pass_criteria"]
        M += [f"## {i}. {c['id']}", f"- Nombre: {df['name']}", f"- Nivel: L{c['nivel']} | Grupo: {c['grupo']} | CWE: {df['cwe']} | Fuente: {df['verification_source']}",
              f"- Endpoint: {df['endpoint']} | Método del caso: {df['http_method']}", f"- Regla: {df['rule_to_verify']}",
              f"- Criterios: {json.dumps(cr, ensure_ascii=False)}", f"- Esperado: {c['esperado']} | Obtenido por pasada: {c['veredictos']} | Inestable: {'sí' if len(set(c['veredictos']))>1 else 'no'}"]
        for pr in df["probes"]:
            M.append(f"- Sonda enviada: {json.dumps(pr, ensure_ascii=False)}")
        for n, r in enumerate(c["reps"], 1):
            M.append(f"- Pasada {n}: estado={r['overall_status']} intentos={r['attempts_used']}/{r['iteration_limit']} defectos={r['defect_count']}")
            M.append(f"  - Evidencia resumen: {r['summary_evidence']}")
            for at in r["attempts"]:
                M.append(f"  - Intento {at['probe_id']}: HTTP={at['http_status']} ms={at['elapsed_ms']} control={at['control_status']} canario={at['canary_token']}")
                M.append(f"    - Evidencia: {at['evidence']}")
                M.append(f"    - Nota: {at['note']}")
        M.append("")
    open(os.path.join(a.out, "bateria50_completa.md"), "w", encoding="utf-8").write("\n".join(M))
    allms = [m for c in cases.values() for m in c["ms"]]
    fp = [k for k, c in cases.items() if c["esperado"] == "CONTROL_FALLIDO" and c["veredictos"][0] == "CONTROL_EFECTIVO"]
    ff = [k for k, c in cases.items() if c["esperado"] == "CONTROL_EFECTIVO" and c["veredictos"][0] == "CONTROL_FALLIDO"]
    err = [k for k, c in cases.items() if c["veredictos"][0] == "ERROR_EJECUCION"]
    ok = [k for k, c in cases.items() if c["veredictos"][0] == c["esperado"]]
    unstable = [k for k, c in cases.items() if len(set(c["veredictos"])) > 1]
    out = {"reps": a.reps, "total": len(cases), "coinciden": len(ok), "falsos_aprobados": fp, "falsos_fallidos": ff,
           "error_ejecucion": err, "inestables": unstable, "receptor_caido": recv_down,
           "ms_mediana": statistics.median(allms), "ms_p95": pct(allms, .95), "ms_max": max(allms),
           "wall_s": {g: [d["wall_s"] for d in l] for g, l in runs.items()},
           "load_errors": {g: [d["load_errors"] for d in l] for g, l in runs.items()}, "casos": cases}
    json.dump(out, open(os.path.join(a.out, "bateria50.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    L = ["# Batería de 50 casos (L1 a L5)", "", f"Repeticiones: {a.reps}. Casos: {len(cases)}. Coinciden con lo esperado: {len(ok)}/{len(cases)}.", "",
         f"- Falsos aprobados: {len(fp)} {fp}", f"- Falsos fallidos: {len(ff)} {ff}", f"- ERROR_EJECUCION: {len(err)} {err}",
         f"- Inestables entre repeticiones: {len(unstable)} {unstable}",
         f"- Tiempo por sonda (ms): mediana {out['ms_mediana']}, p95 {out['ms_p95']}, máx {out['ms_max']}",
         f"- Duración de cada pasada (s): {out['wall_s']}", f"- Receptor caído (L4 fixture): {recv_down}", "",
         "| Caso | Nivel | Esperado | Obtenido | HTTP | ms máx | OK |", "|---|---|---|---|---|---|---|"]
    for k, c in sorted(cases.items(), key=lambda kv: (kv[1]["nivel"], kv[0])):
        L.append(f"| {k} | L{c['nivel']} | {c['esperado']} | {'/'.join(sorted(set(c['veredictos'])))} | {c['status'][0]} | {max(c['ms']) if c['ms'] else '-'} | {'sí' if c['veredictos'][0]==c['esperado'] else 'NO'} |")
    open(os.path.join(a.out, "bateria50.md"), "w", encoding="utf-8").write("\n".join(L) + "\n")
    print("\n".join(L[:12]))


if __name__ == "__main__":
    main()
