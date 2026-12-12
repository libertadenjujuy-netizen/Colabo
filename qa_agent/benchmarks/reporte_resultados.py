"""Genera reportes/reporte_resultados.html (autocontenido) con los resultados del lab real
(out_lab.json + grupo lab de bateria50.json). No ejecuta pruebas.
Uso: PYTHONPATH=. python -m qa_agent.benchmarks.reporte_resultados"""
import glob, json, os, re
H = os.path.dirname(os.path.abspath(__file__)); R = os.path.join(H, "reportes")
L = lambda p: json.load(open(p, encoding="utf-8"))
base_defs = {}
for f in glob.glob(os.path.join(H, "catalog", "*.json")):
    d = L(f); base_defs[d["id"]] = d

def extract(texts):
    t = "\n".join(texts); out = []
    seen = set()
    for m in re.finditer(r'"username":"([^"]*)","password":"([^"]*)"(?:,"email":"([^"]*))?', t):
        if m.group(1, 2) not in seen:
            seen.add(m.group(1, 2)); out.append(f"usuario: {m.group(1)} | clave: {m.group(2)}")
    out += ["flag: " + m for m in dict.fromkeys(re.findall(r"CTF\{\w+\}", t))]
    m = re.search(r"root:x:0:0:[^\n'<]*", t)
    if m: out.append("archivo leído del servidor (/etc/passwd): " + m.group(0))
    out += ["archivo escrito en el servidor: " + m for m in dict.fromkeys(re.findall(r"/uploads/[\w\-]+\.\w+(?:\.\w+)*", t))]
    out += ["token de callback recibido: " + m for m in dict.fromkeys(re.findall(r"audit_\w+_?[0-9a-f]{8}", t))]
    if "qa_benign_marker" in t: out.append("comando ejecutado en el servidor: salida 'qa_benign_marker'")
    m = re.search(r"Error: [^<]*", t)
    if m: out.append("mensaje del servidor: " + m.group(0))
    return out or ["Sin datos expuestos"]

rows = []
o = L(os.path.join(R, "out_lab.json"))
for r in o["results"]:
    rows.append(dict(origen="out_lab.json (1 pasada)", id=r["case_id"], nombre=r["name"], nivel=r["validation_level"], endpoint=r["endpoint"],
                     defn=base_defs.get(r["case_id"]), esperado=None, reps=[r]))
b = L(os.path.join(R, "bateria50.json"))
for k, c in b["casos"].items():
    if c["grupo"] == "lab":
        df = c["definicion"]
        rows.append(dict(origen="bateria50.json (3 pasadas)", id=k, nombre=df["name"], nivel=c["nivel"], endpoint=df["endpoint"], defn=df, esperado=c["esperado"], reps=c["reps"]))
out = []
for r in sorted(rows, key=lambda x: (x["nivel"], x["id"])):
    ev = [a["evidence"] for rep in r["reps"][:1] for a in rep["attempts"]]
    ip = "10.10.10.5" + ("  (callback a 10.10.10.100)" if r["nivel"] == 4 else "")
    out.append(dict(id=r["id"], nombre=r["nombre"], nivel=f"L{r['nivel']}", ip=ip, endpoint=r["endpoint"], origen=r["origen"],
                    estado=sorted({x["overall_status"] for x in r["reps"]}), esperado=r["esperado"], datos=extract(ev), sonda=(r["defn"] or {}).get("probes"),
                    reps=[dict(estado=x["overall_status"], intentos=f"{x['attempts_used']}/{x['iteration_limit']}", defectos=x["defect_count"], resumen=x["summary_evidence"],
                               attempts=x["attempts"]) for x in r["reps"]]))
data = json.dumps(out, ensure_ascii=False).replace("</", "<\\/")
PAGE = r"""<!DOCTYPE html><html lang="es"><head><meta charset="utf-8"><title>Resultados del lab (ctf_lab)</title><style>
body{font:14px system-ui,sans-serif;margin:0;background:#f4f6fa;color:#1b2333}header{background:#1f3864;color:#fff;padding:12px 20px}h1{margin:0;font-size:19px}
.f{display:flex;flex-wrap:wrap;gap:10px;padding:10px 20px;background:#fff;border-bottom:1px solid #d5dbe8;position:sticky;top:0;z-index:2}
select,input{padding:5px 8px;border:1px solid #b8c2d6;border-radius:4px;font:inherit}input{min-width:260px}
table{border-collapse:collapse;width:calc(100% - 40px);margin:14px 20px;background:#fff}th,td{padding:6px 8px;border-bottom:1px solid #e3e8f2;text-align:left;vertical-align:top}
th{background:#e8edf7;white-space:nowrap}tr.c{cursor:pointer}tr.c:hover{background:#f0f4ff}.b{padding:2px 8px;border-radius:10px;font-size:12px;white-space:nowrap}
.CONTROL_EFECTIVO{background:#c6e0b4}.CONTROL_FALLIDO{background:#f8cbad}.ERROR_EJECUCION{background:#ffe699}
.dx{font-family:Consolas,monospace;font-size:12px;word-break:break-all}.dx.s{color:#6b7488;font-family:inherit}
tr.det td{background:#fafbff;padding:10px 16px}.sc{max-height:420px;overflow:auto;border:1px solid #d5dbe8;background:#fff;padding:8px}
pre{white-space:pre-wrap;word-break:break-word;margin:2px 0 8px;background:#f7f8fc;border:1px solid #e0e5f0;padding:6px;border-radius:4px}h4{margin:10px 0 2px}</style></head><body>
<header><h1>Resultados del laboratorio ctf_lab</h1></header>
<div class="f"><label>Nivel <select id="fn"><option value="">Todos</option><option>L1</option><option>L2</option><option>L3</option><option>L4</option><option>L5</option></select></label>
<label>Estado <select id="fe"><option value="">Todos</option><option>CONTROL_EFECTIVO</option><option>CONTROL_FALLIDO</option><option>ERROR_EJECUCION</option></select></label>
<label>IP <select id="fi"></select></label><label><input type="checkbox" id="fd"> Solo con datos expuestos</label>
<input id="q" placeholder="Buscar texto, caso, endpoint o dato"><span id="cnt"></span></div>
<table><thead><tr><th>Caso / Escenario</th><th>Nivel</th><th>IP / Host objetivo</th><th>Endpoint</th><th>Estado</th><th>Datos extraídos / Credenciales y tokens</th><th></th></tr></thead><tbody id="t"></tbody></table>
<script id="d" type="application/json">__DATA__</script>
<script>
const D=JSON.parse(document.getElementById('d').textContent);
const el=(t,c,x)=>{const e=document.createElement(t);if(c)e.className=c;if(x!==undefined)e.textContent=x;return e};
const g=i=>document.getElementById(i);
g('fi').append(new Option('Todas',''));[...new Set(D.map(r=>r.ip.split(' ')[0]))].forEach(i=>g('fi').append(new Option(i,i)));
const none='Sin datos expuestos';
const pre=(t,o)=>[el('h4','',t),el('pre','',typeof o==='string'?o:JSON.stringify(o,null,1))];
function det(r){const td=el('td');td.colSpan=7;const s=el('div','sc');
s.append(el('div','','Origen: '+r.origen+(r.esperado?' | Esperado: '+r.esperado:'')),...pre('Sonda enviada (método, parámetros, cookies, cabeceras, archivo, canario)',r.sonda||'(definición no disponible)'));
r.reps.forEach((x,i)=>{s.append(el('h4','','Repetición '+(i+1)+': '+x.estado+' | intentos '+x.intentos+' | defectos '+x.defectos),...pre('Evidencia resumen',x.resumen));
x.attempts.forEach(a=>s.append(el('div','','Intento '+a.probe_id+': HTTP '+a.http_status+' | '+a.elapsed_ms+' ms | '+a.control_status+' | canario '+a.canary_token),...pre('Respuesta/evidencia',a.evidence),...pre('Nota',a.note)))});
td.append(s);const tr=el('tr','det');tr.append(td);return tr}
function draw(){const q=g('q').value.toLowerCase();
const L=D.filter(r=>(!g('fn').value||r.nivel==g('fn').value)&&(!g('fe').value||r.estado.includes(g('fe').value))&&(!g('fi').value||r.ip.startsWith(g('fi').value))&&(!g('fd').checked||r.datos[0]!==none)&&(!q||(r.id+r.nombre+r.endpoint+r.datos.join(' ')).toLowerCase().includes(q)));
const t=g('t');t.textContent='';g('cnt').textContent=L.length+' de '+D.length;
L.forEach(r=>{const tr=el('tr','c');let o=null;const c=[el('td','',r.id+' - '+r.nombre),el('td','',r.nivel),el('td','',r.ip),el('td','',r.endpoint)];
const e=el('td');r.estado.forEach(s=>{e.append(el('span','b '+s,s),document.createTextNode(' '))});c.push(e);
const d=el('td');r.datos.forEach(x=>d.append(el('div','dx'+(x===none?' s':''),x)));c.push(d);c.push(el('td','','Ver detalle técnico'));tr.append(...c);
tr.onclick=()=>{if(o){o.remove();o=null}else{o=det(r);tr.after(o)}};t.append(tr)})}
['fn','fe','fi','fd'].forEach(i=>g(i).onchange=draw);g('q').oninput=draw;draw();
</script></body></html>"""
p = os.path.join(R, "reporte_resultados.html"); open(p, "w", encoding="utf-8").write(PAGE.replace("__DATA__", data)); print(p, len(out))
for r in out: print(r["id"], r["datos"])
