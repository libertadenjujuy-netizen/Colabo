"""Genera reportes/bateria50_credenciales.html: solo IP y credenciales por prueba.
Uso: python -m qa_agent.benchmarks.vista_credenciales"""
import html, json, os, re
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reportes")
d = json.load(open(os.path.join(R, "bateria50.json"), encoding="utf-8"))
IP = {"lab": "10.10.10.5 (víctima; accedida como localhost:8080)", "fixture": "127.0.0.1 (servidor de pruebas local, puerto efímero)"}
ID = re.compile(r"auth|cookie|token|user|role|key", re.I)
CR = re.compile(r"user|pass|pwd|token|key|login", re.I)
rows = []
for i, (cid, c) in enumerate(sorted(d["casos"].items(), key=lambda kv: (kv[1]["nivel"], kv[0])), 1):
    p = c["definicion"]["probes"][0]; cr = []
    for k, v in (p.get("cookies") or {}).items(): cr.append(f"cookie {k}={v}")
    for k, v in (p.get("headers") or {}).items():
        if ID.search(k): cr.append(f"header {k}: {v}")
    for k, v in (p.get("data") or {}).items():
        if CR.search(k): cr.append(f"formulario {k}={v}")
    for k, v in (p.get("params") or {}).items():
        if CR.search(k): cr.append(f"consulta {k}={v}")
    ip = IP[c["grupo"]]
    if "callback" in json.dumps(p) or p.get("requires_canary"):
        ip += "; callback a " + ("10.10.10.100:8888" if c["grupo"] == "lab" else "127.0.0.1 (mismo servidor)")
    rows.append((i, cid, f"L{c['nivel']}", c["grupo"], ip, cr))
e = html.escape
body = "".join(f"<tr><td>{i}</td><td>{e(cid)}</td><td>{n}</td><td>{g}</td><td>{e(ip)}</td><td>{'<br>'.join(map(e, cr)) if cr else '<i>ninguna (anónima)</i>'}</td></tr>" for i, cid, n, g, ip, cr in rows)
page = f"""<!DOCTYPE html><html lang="es"><head><meta charset="utf-8"><title>IP y credenciales por prueba</title>
<style>body{{font:14px system-ui,sans-serif;margin:20px;background:#f4f6fa}}table{{border-collapse:collapse;width:100%;background:#fff}}
th,td{{padding:6px 8px;border-bottom:1px solid #e3e8f2;text-align:left;vertical-align:top}}th{{background:#1f3864;color:#fff}}</style></head><body>
<h2>IP y credenciales por prueba ({len(rows)} casos)</h2>
<p>Credenciales = datos de identidad que la sonda envía (valores de prueba del catálogo, no reales).</p>
<table><tr><th>#</th><th>Caso</th><th>Nivel</th><th>Grupo</th><th>IP destino</th><th>Credenciales enviadas</th></tr>{body}</table></body></html>"""
out = os.path.join(R, "bateria50_credenciales.html"); open(out, "w", encoding="utf-8").write(page); print(out, sum(1 for r in rows if r[5]), "con credenciales")
