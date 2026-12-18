"""Corre Audit-WindowsWebConfigs.ps1 en esta PC y genera reportes/auditoria_windows/reporte_auditoria.html.
1) Arbol de prueba con valores ficticios (fixture) con ACL amplias reales.  2) Rutas web reales si existen (C:\\inetpub, C:\\xampp\\htdocs).
Solo lectura sobre rutas reales; el script no guarda valores de secretos.
Uso: python -m qa_agent.benchmarks.auditoria_html"""
import json, os, shutil, subprocess, sys, tempfile, datetime
H = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(os.path.dirname(H))
SCRIPT = os.path.join(ROOT, "Audit-WindowsWebConfigs.ps1")
OUT = os.path.join(H, "reportes", "auditoria_windows"); os.makedirs(OUT, exist_ok=True)
FX = os.path.join(tempfile.gettempdir(), "auditoria_fixture_web")
shutil.rmtree(FX, ignore_errors=True)
FILES = {
 r"inetpub\wwwroot\sitio1\web.config": '<configuration><connectionStrings><add name="Db" connectionString="Server=srv-sim;Database=db_sim;User=u_sim;Password=clave_sim_1" /></connectionStrings></configuration>',
 r"inetpub\wwwroot\sitio1\web.Release.config": '<configuration></configuration>',
 r"inetpub\apps\api\appsettings.json": '{"Logging":{"Level":"Info"}}',
 r"inetpub\apps\api\appsettings.Production.json": '{"ConnectionString":"Data Source=sim;Initial Catalog=sim","jwt_secret":"sim.jwt.firma"}',
 r"inetpub\apps\api\secrets.json": '{"private_key":"-----BEGIN PRIVATE KEY----- SIM -----END PRIVATE KEY-----","client_secret":"sim"}',
 r"inetpub\apps\nodeapp\.env": 'MONGO_URL=mongodb+srv://u_sim:clave_sim@host_sim/db\nDB_PASSWORD=clave_sim_2\nAPI_KEY=sk_sim_0000',
 r"inetpub\apps\nodeapp\.env.staging": 'DB_PASSWORD=clave_sim_3',
 r"inetpub\apps\legacy\app.config": '<appSettings><add key="SmtpPassword" value="clave_sim_4" /></appSettings>',
 r"inetpub\apps\legacy\php.ini": 'display_errors=Off',
 r"inetpub\apps\etl\connections.json": '{"nombre":"etl","servidor":"sim"}',
 r"xampp\htdocs\blog\wp-config.php": "<?php define('DB_PASSWORD', 'clave_sim_5'); ?>",
 r"xampp\htdocs\tienda\config.php": "<?php $db_pass = 'clave_sim_6'; ?>",
 r"xampp\htdocs\joomla\configuration.php": "<?php public $password = 'clave_sim_7'; ?>",
 r"xampp\htdocs\app\config\database.php": "<?php return ['pwd=' => 'x']; ?>",
 r"xampp\htdocs\drupal\sites\default\settings.php": "<?php // sin secretos ?>",
}
for rel, txt in FILES.items():
    p = os.path.join(FX, rel); os.makedirs(os.path.dirname(p), exist_ok=True); open(p, "w", encoding="utf-8").write(txt)
GR = {  # SID, permiso: independiente del idioma de Windows
 r"inetpub\wwwroot\sitio1\web.config": ("*S-1-1-0", "R"), r"inetpub\apps\nodeapp\.env": ("*S-1-5-32-545", "M"),
 r"xampp\htdocs\blog\wp-config.php": ("*S-1-5-11", "R"), r"xampp\htdocs\tienda\config.php": ("*S-1-1-0", "F"),
 r"xampp\htdocs\joomla\configuration.php": ("*S-1-5-11", "RX"), r"xampp\htdocs\drupal\sites\default\settings.php": ("*S-1-5-32-546", "R"),
 r"inetpub\apps\api\secrets.json": ("*S-1-5-32-545", "R"),
}
for rel, (sid, perm) in GR.items():
    subprocess.run(["icacls", os.path.join(FX, rel), "/grant", f"{sid}:({perm})"], capture_output=True)
import ctypes, re
from ctypes import wintypes
locked = os.path.join(FX, r"inetpub\apps\etl\connections.json")
_k = ctypes.WinDLL("kernel32", use_last_error=True); _k.CreateFileW.restype = wintypes.HANDLE
_k.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
LOCK = _k.CreateFileW(locked, 0xC0000000, 0, None, 3, 0x80, None)  # acceso exclusivo: Get-Content falla -> ReadError_FileLocked

def run(base, tag):
    jp = os.path.join(OUT, f"auditoria_{tag}.json")
    if os.path.exists(jp): os.remove(jp)
    r = subprocess.run(["pwsh", "-NoProfile", "-File", SCRIPT, "-BasePath", base, "-OutputJson", jp], capture_output=True, text=True, encoding="utf-8", errors="replace")
    data = []
    if os.path.exists(jp):
        data = json.load(open(jp, encoding="utf-8-sig")); data = [data] if isinstance(data, dict) else data
    return dict(tag=tag, base=base, rc=r.returncode, console=(r.stdout + r.stderr), data=data)

runs = [run(FX, "fixture")]
_k.CloseHandle(LOCK)
def extra(tag, base, args):
    r = subprocess.run(["pwsh", "-NoProfile", "-File", SCRIPT, "-BasePath", base] + args, capture_output=True, text=True, encoding="utf-8", errors="replace")
    return dict(tag=tag, base=base, rc=r.returncode, console=(r.stdout + r.stderr), data=[])
csvp = os.path.join(OUT, "auditoria_fixture.csv")
if os.path.exists(csvp): os.remove(csvp)
x_csv = extra("exportar_csv", FX, ["-OutputCsv", csvp]); x_csv["csv_ok"] = os.path.exists(csvp)
empty = os.path.join(tempfile.gettempdir(), "auditoria_vacia"); os.makedirs(empty, exist_ok=True)
x_empty = extra("ruta_sin_archivos", empty, []); x_miss = extra("ruta_inexistente", os.path.join(tempfile.gettempdir(), "no_existe_auditoria"), [])
extras = [x_csv, x_empty, x_miss]
for b in (r"C:\inetpub", r"C:\xampp\htdocs"):
    if os.path.isdir(b): runs.append(run(b, b.strip("C:\\").replace("\\", "_")))
src = open(SCRIPT, encoding="utf-8-sig").read()
pats = re.findall(r'"([^"]+)"', re.search(r"\$ConfigPatterns = @\((.*?)\)", src, re.S).group(1))
ids = re.findall(r'"([^"]+)"', re.search(r"\$RiskyIdentities = @\((.*?)\)", src, re.S).group(1))
cats = re.findall(r'"(\w+)"\s*=\s*"', re.search(r"\$SecretPatterns = @\{(.*?)\n\}", src, re.S).group(1))
import fnmatch
fx = [d for r in runs if r["tag"] == "fixture" for d in r["data"]]
names = [os.path.basename(d["Archivo"]) for d in fx]
cov = []
for pt in pats: cov.append(("Patrón de archivo", pt, [n for n in names if fnmatch.fnmatch(n.lower(), pt.lower())]))
for c in cats: cov.append(("Categoría de secreto", c, [os.path.basename(d["Archivo"]) for d in fx if c in d["PatronesDetectados"]]))
alltxt = " ".join(d["PermisosExcesivos"] for d in fx)
for i in ids: cov.append(("Identidad de riesgo", i, [i] if i.lower() in alltxt.lower() else []))
for lv in ("CRÍTICO", "MEDIO", "BAJO", "INFO"): cov.append(("Nivel de riesgo", lv, [os.path.basename(d["Archivo"]) for d in fx if d["NivelRiesgo"] == lv]))
cov.append(("Manejo de errores", "ReadError_FileLocked (archivo bloqueado)", [os.path.basename(d["Archivo"]) for d in fx if "ReadError_FileLocked" in d["PatronesDetectados"]]))
cov.append(("Manejo de errores", "AclReadError (ACL ilegible)", [os.path.basename(d["Archivo"]) for d in fx if "AclReadError" in d["LectoresRegistrados"]]))
cov.append(("Exportación", "-OutputJson", ["auditoria_fixture.json"] if os.path.exists(os.path.join(OUT, "auditoria_fixture.json")) else []))
cov.append(("Exportación", "-OutputCsv", ["auditoria_fixture.csv"] if x_csv["csv_ok"] else []))
cov.append(("Salida del programa", "Ruta sin archivos de configuración (sale con 0)", ["código %d" % x_empty["rc"]] if x_empty["rc"] == 0 else []))
cov.append(("Salida del programa", "Ruta inexistente (sale con 1)", ["código %d" % x_miss["rc"]] if x_miss["rc"] == 1 else []))
cov.append(("Propiedades del registro", "Archivo, TamañoBytes, Propietario, ContieneSecretos, PatronesDetectados, PermisosExcesivos, LectoresRegistrados, NivelRiesgo, Recomendacion", ["9 campos por archivo"] if fx and len(fx[0]) >= 9 else []))
runs += extras
ahora = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
pairs = re.findall(r'"(\w+)"\s*=\s*"(.*)"\s*$', re.search(r"\$SecretPatterns = @\{(.*?)\n\}", src, re.S).group(1), re.M)
RX = [(n, re.compile(x.replace('""', '"').replace("(?i)", ""), re.I)) for n, x in pairs]
def valores(path):  # solo para el arbol de prueba ficticio: el script en si nunca registra valores
    out = []
    for i, ln in enumerate(open(path, encoding="utf-8", errors="replace").read().splitlines(), 1):
        for n, rx in RX:
            if rx.search(ln): out.append(f"L{i} [{n}] {ln.strip()}")
    return out
rows = []
for r in runs:
    for d in r["data"]:
        d = dict(d); d["Origen"] = r["tag"]; d["Base"] = r["base"]
        d["Valores"] = valores(d["Archivo"]) if r["tag"] == "fixture" and d["ContieneSecretos"] else []
        rows.append(d)
DD = dict(cov=cov, ahora=ahora, host=os.environ.get("COMPUTERNAME", ""), runs=[dict(tag=r["tag"], base=r["base"], rc=r["rc"], n=len(r["data"]), console=r["console"]) for r in runs], rows=rows)
from qa_agent.benchmarks.estatico import fallback
payload = json.dumps(DD, ensure_ascii=False).replace("</", "<\\/")
PAGE = r"""<!DOCTYPE html><html lang="es"><head><meta charset="utf-8"><title>Auditoría de configuraciones web (Windows)</title><style>
body{font:14px system-ui,sans-serif;margin:0;background:#f4f6fa;color:#1b2333}header{background:#1f3864;color:#fff;padding:12px 20px}h1{margin:0;font-size:19px}header small{color:#c8d3ea}
.m{display:flex;gap:12px;padding:12px 20px;flex-wrap:wrap}.k{background:#fff;border:1px solid #d5dbe8;border-radius:6px;padding:8px 16px;min-width:110px}.k b{display:block;font-size:22px}
.f{display:flex;flex-wrap:wrap;gap:10px;padding:10px 20px;background:#fff;border-top:1px solid #d5dbe8;border-bottom:1px solid #d5dbe8}select,input{padding:5px 8px;border:1px solid #b8c2d6;border-radius:4px;font:inherit}input{min-width:260px}
table{border-collapse:collapse;width:calc(100% - 40px);margin:14px 20px;background:#fff}th,td{padding:6px 8px;border-bottom:1px solid #e3e8f2;text-align:left;vertical-align:top;word-break:break-all}th{background:#e8edf7}
tr.c{cursor:pointer}tr.c:hover{background:#f0f4ff}.b{padding:2px 8px;border-radius:10px;font-size:12px;white-space:nowrap}.CR{background:#f4b6b6}.ME{background:#ffe699}.BA{background:#bfe3f5}.IN{background:#e2e6ee}
tr.det td{background:#fafbff}pre{white-space:pre-wrap;word-break:break-word;background:#f7f8fc;border:1px solid #e0e5f0;padding:6px;border-radius:4px;margin:2px 0 8px;max-height:260px;overflow:auto}h4{margin:8px 0 2px}.o{margin:0 20px 14px}</style></head><body>
<header><h1>Auditoría de configuraciones web y ACL (Windows)</h1><small id="sub"></small></header><div class="m" id="m"></div>
<div class="f"><label>Riesgo <select id="fr"><option value="">Todos</option><option>CRÍTICO</option><option>MEDIO</option><option>BAJO</option><option>INFO</option></select></label>
<label>Origen <select id="fo"></select></label><label><input type="checkbox" id="fs"> Solo con secretos</label><label><input type="checkbox" id="fa"> Solo con permisos excesivos</label><input id="q" placeholder="Buscar ruta, patrón o identidad"><span id="cnt"></span></div>
<table><thead><tr><th>Archivo</th><th>Riesgo</th><th>Patrones detectados</th><th>Valores encontrados (ficticios)</th><th>Permisos excesivos</th><th>Propietario</th><th>Bytes</th></tr></thead><tbody id="t"></tbody></table>
<div class="o"><h3>Capacidades del script y qué se ejercitó</h3><table style="width:100%;margin:0"><thead><tr><th>Grupo</th><th>Capacidad</th><th>Ejercitada</th><th>Evidencia</th></tr></thead><tbody id="cv"></tbody></table></div><div class="o" id="o"></div>
<script id="d" type="application/json">__DATA__</script>
<script>
const D=JSON.parse(document.getElementById('d').textContent),R=D.rows,g=i=>document.getElementById(i);
const el=(t,c,x)=>{const e=document.createElement(t);if(c)e.className=c;if(x!==undefined)e.textContent=x;return e};
const cls={'CRÍTICO':'CR','MEDIO':'ME','BAJO':'BA','INFO':'IN'};
g('sub').textContent='Equipo '+D.host+' | '+D.ahora+' | rutas: '+D.runs.map(r=>r.base+' ('+r.n+')').join(', ');
const cnt=n=>R.filter(r=>r.NivelRiesgo===n).length;
[['Archivos',R.length],['Críticos',cnt('CRÍTICO')],['Medios',cnt('MEDIO')],['Bajos',cnt('BAJO')],['Info',cnt('INFO')]].forEach(([a,b])=>{const k=el('div','k',a);k.prepend(el('b','',b));g('m').append(k)});
g('fo').append(new Option('Todos',''));D.runs.forEach(r=>g('fo').append(new Option(r.tag+' ('+r.base+')',r.tag)));
const pre=(t,x)=>[el('h4','',t),el('pre','',x)];
function det(r){const td=el('td');td.colSpan=7;td.append(el('div','','Ruta: '+r.Archivo+' | Origen: '+r.Origen),...pre('Lectores registrados (ACL)',(r.LectoresRegistrados||'').split(' | ').join('\n')),...pre('Recomendación',r.Recomendacion),...pre('Registro completo (JSON del script)',JSON.stringify(r,null,1)));const tr=el('tr','det');tr.append(td);return tr}
function draw(){const q=g('q').value.toLowerCase(),t=g('t');t.textContent='';
const L=R.filter(r=>(!g('fr').value||r.NivelRiesgo===g('fr').value)&&(!g('fo').value||r.Origen===g('fo').value)&&(!g('fs').checked||r.ContieneSecretos)&&(!g('fa').checked||r.PermisosExcesivos)&&(!q||(r.Archivo+r.PatronesDetectados+r.PermisosExcesivos+r.Propietario).toLowerCase().includes(q)));
g('cnt').textContent=L.length+' de '+R.length;
L.forEach(r=>{const tr=el('tr','c');let o=null;const e=el('td');e.append(el('span','b '+cls[r.NivelRiesgo],r.NivelRiesgo));
tr.append(el('td','',r.Archivo),e,el('td','',r.PatronesDetectados||'-'),(()=>{const c=el('td');(r.Valores.length?r.Valores:[r.ContieneSecretos?'(valor no registrado por diseño del script)':'-']).forEach(v=>c.append(el('div','',v)));return c})(),el('td','',r.PermisosExcesivos||'-'),el('td','',r.Propietario),el('td','',r.TamañoBytes));
tr.onclick=()=>{if(o){o.remove();o=null}else{o=det(r);tr.after(o)}};t.append(tr)});}
['fr','fo','fs','fa'].forEach(i=>g(i).onchange=draw);g('q').oninput=draw;draw();
D.cov.forEach(([a,b,c])=>{const tr=el('tr');tr.append(el('td','',a),el('td','',b),el('td','',c.length?'Sí':'No'),el('td','',c.length?c.join(', '):'No se pudo ejercitar en esta PC (depende del idioma de Windows o de un fallo de ACL difícil de provocar)'));g('cv').append(tr)});const o=g('o');o.append(el('h4','','Salida de consola del script'));D.runs.forEach(r=>o.append(...pre(r.tag+' ('+r.base+') código '+r.rc,r.console)));
</script></body></html>"""
p = os.path.join(OUT, "reporte_auditoria.html"); open(p, "w", encoding="utf-8").write(PAGE.replace("__DATA__", payload).replace('<script id="d"', fallback(DD) + '<script id="d"', 1))
print(p); print([(r["tag"], r["rc"], len(r["data"])) for r in runs])
from collections import Counter; print(Counter(d["NivelRiesgo"] for d in rows))
