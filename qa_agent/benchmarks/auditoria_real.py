"""Audita una carpeta REAL y escribe un HTML con los valores reales hallados, FUERA del repo.
Uso: python -m qa_agent.benchmarks.auditoria_real <carpeta> [<salida>]   (salida por defecto: C:\\Users\\<u>\\AuditoriaLocal)
No commitear la salida: contiene credenciales reales."""
import json, os, re, subprocess, sys, datetime
H = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(os.path.dirname(H))
SCRIPT = os.path.join(ROOT, "Audit-WindowsWebConfigs.ps1")
base = sys.argv[1]; OUT = sys.argv[2] if len(sys.argv) > 2 else os.path.join(os.path.expanduser("~"), "AuditoriaLocal")
if os.path.abspath(OUT).lower().startswith(ROOT.lower()): sys.exit("La salida no puede estar dentro del repo.")
os.makedirs(OUT, exist_ok=True); jp = os.path.join(OUT, "auditoria_real.json")
if os.path.exists(jp): os.remove(jp)
r = subprocess.run(["pwsh", "-NoProfile", "-File", SCRIPT, "-BasePath", base, "-OutputJson", jp], capture_output=True, text=True, encoding="utf-8", errors="replace")
data = []
if os.path.exists(jp):
    data = json.load(open(jp, encoding="utf-8-sig")); data = [data] if isinstance(data, dict) else data
src = open(SCRIPT, encoding="utf-8-sig").read()
pairs = re.findall(r'"(\w+)"\s*=\s*"(.*)"\s*$', re.search(r"\$SecretPatterns = @\{(.*?)\n\}", src, re.S).group(1), re.M)
RX = [(n, re.compile(x.replace('""', '"').replace("(?i)", ""), re.I)) for n, x in pairs]
def valores(path):
    out = []
    try: lines = open(path, encoding="utf-8", errors="replace").read().splitlines()
    except OSError: return ["(no se pudo leer)"]
    for i, ln in enumerate(lines, 1):
        for n, rx in RX:
            if rx.search(ln): out.append(f"L{i} [{n}] {ln.strip()}")
    return out
for d in data:
    d["Origen"] = "real"; d["Base"] = base; d["Valores"] = valores(d["Archivo"]) if d["ContieneSecretos"] else []
a = open(os.path.join(H, "auditoria_html.py"), encoding="utf-8").read()
PAGE = eval("r" + re.search(r'PAGE = r(""".*?""")', a, re.S).group(1))
DD = dict(cov=[], ahora=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), host=os.environ.get("COMPUTERNAME", ""),
    runs=[dict(tag="real", base=base, rc=r.returncode, n=len(data), console=r.stdout + r.stderr)], rows=data)
from qa_agent.benchmarks.estatico import fallback
payload = json.dumps(DD, ensure_ascii=False).replace("</", "<\\/")
p = os.path.join(OUT, "reporte_auditoria_real.html"); open(p, "w", encoding="utf-8").write(PAGE.replace("__DATA__", payload).replace('<script id="d"', fallback(DD) + '<script id="d"', 1).replace("Valores encontrados (ficticios)", "Valores encontrados (REALES)"))
print(p, r.returncode, len(data))
for d in data: print(d["NivelRiesgo"].encode("ascii", "replace").decode(), d["Archivo"], d["PatronesDetectados"], "|", d["PermisosExcesivos"].encode("ascii", "replace").decode())
