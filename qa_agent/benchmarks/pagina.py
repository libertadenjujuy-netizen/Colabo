"""Genera reportes/bateria50.html (autocontenido) desde reportes/bateria50.json.
Uso: python -m qa_agent.benchmarks.pagina"""
import json, os
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reportes")
d = json.load(open(os.path.join(R, "bateria50.json"), encoding="utf-8"))
data = json.dumps(d, ensure_ascii=False).replace("</", "<\\/")
HTML = r"""<!DOCTYPE html><html lang="es"><head><meta charset="utf-8"><title>Batería de 50 casos</title>
<style>
body{font:14px system-ui,Segoe UI,sans-serif;margin:0;background:#f4f6fa;color:#1b2333}
header{background:#1f3864;color:#fff;padding:14px 20px}h1{margin:0 0 10px;font-size:20px}
.m{display:flex;flex-wrap:wrap;gap:8px}.k{background:#2d4a85;border-radius:6px;padding:6px 12px;min-width:110px}
.k b{display:block;font-size:20px}.k.bad b{color:#ffb4a8}.k span{font-size:11px;opacity:.85}
.f{display:flex;flex-wrap:wrap;gap:10px;padding:12px 20px;background:#fff;border-bottom:1px solid #d5dbe8;position:sticky;top:0;z-index:2}
select,input{padding:5px 8px;border:1px solid #b8c2d6;border-radius:4px;font:inherit}input{min-width:260px}
table{border-collapse:collapse;width:calc(100% - 40px);margin:14px 20px;background:#fff}
th,td{padding:6px 8px;border-bottom:1px solid #e3e8f2;text-align:left;vertical-align:top}
th{background:#e8edf7;cursor:pointer;position:sticky;top:52px;white-space:nowrap}tr.c{cursor:pointer}tr.c:hover{background:#f0f4ff}
.b{padding:2px 8px;border-radius:10px;font-size:12px;white-space:nowrap}
.CONTROL_EFECTIVO,.OK{background:#c6e0b4}.CONTROL_FALLIDO,.DISCREPANCIA{background:#f8cbad}.ERROR_EJECUCION{background:#ffe699}
tr.det td{background:#fafbff;padding:10px 16px}pre{white-space:pre-wrap;word-break:break-word;margin:2px 0 8px;background:#fff;border:1px solid #e0e5f0;padding:6px;border-radius:4px}
h4{margin:10px 0 2px}small{color:#5a667d}
</style></head><body>
<header><h1>Batería de 50 casos (L1 a L5)</h1><div class="m" id="m"></div></header>
<div class="f"><label>Nivel <select id="fn"><option value="">Todos</option><option>L1</option><option>L2</option><option>L3</option><option>L4</option><option>L5</option></select></label>
<label>Grupo <select id="fg"><option value="">Todos</option><option>lab</option><option>fixture</option></select></label>
<label>Veredicto <select id="fv"><option value="">Todos</option><option>CONTROL_EFECTIVO</option><option>CONTROL_FALLIDO</option><option>ERROR_EJECUCION</option></select></label>
<label>Coincidencia <select id="fc"><option value="">Todas</option><option>OK</option><option>DISCREPANCIA</option></select></label>
<input id="q" placeholder="Buscar por texto, ID o endpoint"><span id="cnt"></span></div>
<table><thead><tr id="h"></tr></thead><tbody id="t"></tbody></table>
<script>
const D=JSON.parse(document.getElementById('d').textContent);
const COLS=[["#",null],["ID","id"],["Nombre","nombre"],["Nivel","nivel"],["Grupo","grupo"],["Endpoint","endpoint"],["Método","metodo"],["Esperado","esperado"],["Obtenido","obtenido"],["HTTP","http"],["ms máx","ms"],["Coincide","coincide"]];
const rows=Object.entries(D.casos).map(([id,c])=>{const df=c.definicion,p=df.probes[0];return{id,c,df,p,nombre:df.name,nivel:'L'+c.nivel,grupo:c.grupo,endpoint:df.endpoint,metodo:p.method||df.http_method,esperado:c.esperado,obtenido:[...new Set(c.veredictos)].join(' / '),http:JSON.stringify(c.status[0]),ms:c.ms.length?Math.max(...c.ms):0,coincide:c.veredictos[0]===c.esperado?'OK':'DISCREPANCIA'}})
.sort((a,b)=>a.nivel.localeCompare(b.nivel)||a.id.localeCompare(b.id));
const el=(t,cls,txt)=>{const e=document.createElement(t);if(cls)e.className=cls;if(txt!==undefined)e.textContent=txt;return e};
const m=document.getElementById('m');
[["Casos",D.total],["Repeticiones",D.reps],["Coinciden",D.coinciden+'/'+D.total],["Falsos aprobados",D.falsos_aprobados.length,1],["Falsos fallidos",D.falsos_fallidos.length,1],
["Errores de ejecución",D.error_ejecucion.length,1],["Inestables",D.inestables.length,1],["Mediana ms",D.ms_mediana.toFixed(1)],["p95 ms",D.ms_p95.toFixed(1)],["Máx ms",D.ms_max.toFixed(1)]]
.forEach(([l,v,bad])=>{const k=el('div','k'+(bad&&v>0?' bad':''));k.append(el('b','',v),el('span','',l));m.append(k)});
let sk=null,sd=1;const h=document.getElementById('h');
COLS.forEach(([l,k])=>{const th=el('th','',l);if(k)th.onclick=()=>{sd=sk===k?-sd:1;sk=k;draw()};h.append(th)});
function pre(t,o){const x=el('pre','',typeof o==='string'?o:JSON.stringify(o,null,1));return[el('h4','',t),x]}
function detail(r){const td=el('td');td.colSpan=COLS.length;const{c,df,p}=r;
td.append(el('div','','Regla: '+df.rule_to_verify),el('small','','CWE '+df.cwe+' | Fuente: '+df.verification_source));
td.append(...pre('Sonda enviada (método, parámetros, cookies, headers, archivo, canario)',p));
{const cr={};const hd=p.headers||{};if(p.cookies&&Object.keys(p.cookies).length)cr.cookies=p.cookies;
const ah=Object.fromEntries(Object.entries(hd).filter(([k])=>/auth|cookie|token|user|role|key/i.test(k)));if(Object.keys(ah).length)cr.headers_de_identidad=ah;
const dt=Object.fromEntries(Object.entries(p.data||{}).filter(([k])=>/user|pass|pwd|token|key|login/i.test(k)));if(Object.keys(dt).length)cr.campos_de_formulario=dt;
const q=Object.fromEntries(Object.entries(p.params||{}).filter(([k])=>/user|pass|pwd|token|key|login/i.test(k)));if(Object.keys(q).length)cr.parametros_de_consulta=q;
td.append(...pre('Credenciales enviadas',Object.keys(cr).length?cr:'Ninguna: sonda anónima (sin cookies, sin cabeceras de identidad, sin usuario ni clave)'))}

td.append(...pre('Criterios de aprobación',df.qa_pass_criteria));
td.append(el('h4','','Pasadas (esperado: '+c.esperado+')'));
c.reps.forEach((x,i)=>{td.append(el('div','','Pasada '+(i+1)+': '+x.overall_status+' | intentos '+x.attempts_used+'/'+x.iteration_limit+' | defectos '+x.defect_count));
td.append(...pre('Evidencia resumen',x.summary_evidence));
x.attempts.forEach(a=>{td.append(el('div','','Intento '+a.probe_id+': HTTP '+a.http_status+' | '+a.elapsed_ms+' ms | '+a.control_status+' | canario '+a.canary_token));td.append(...pre('Evidencia',a.evidence),...pre('Nota de evaluación',a.note))})});
const tr=el('tr','det');tr.append(td);return tr}
function draw(){const g=id=>document.getElementById(id).value,q=g('q').toLowerCase();
let L=rows.filter(r=>(!g('fn')||r.nivel==g('fn'))&&(!g('fg')||r.grupo==g('fg'))&&(!g('fv')||r.c.veredictos.includes(g('fv')))&&(!g('fc')||r.coincide==g('fc'))&&(!q||(r.id+r.nombre+r.endpoint+r.df.rule_to_verify).toLowerCase().includes(q)));
if(sk)L=[...L].sort((a,b)=>(a[sk]>b[sk]?1:a[sk]<b[sk]?-1:0)*sd);
const t=document.getElementById('t');t.textContent='';document.getElementById('cnt').textContent=L.length+' de '+rows.length;
L.forEach((r,i)=>{const tr=el('tr','c');let open=null;
[i+1,r.id,r.nombre,r.nivel,r.grupo,r.endpoint,r.metodo,r.esperado,r.obtenido,r.http,r.ms.toFixed?r.ms.toFixed(1):r.ms,r.coincide].forEach((v,j)=>{const td=el('td');
if([7,8,11].includes(j)){td.append(el('span','b '+(j==8?r.c.veredictos[0]:v),v))}else td.textContent=v;tr.append(td)});
tr.onclick=()=>{if(open){open.remove();open=null}else{open=detail(r);tr.after(open)}};t.append(tr)})}
['fn','fg','fv','fc'].forEach(i=>document.getElementById(i).onchange=draw);document.getElementById('q').oninput=draw;draw();
</script></body></html>"""
HTML = HTML.replace("<script>\nconst D=", '<script id="d" type="application/json">' + data + '</script>\n<script>\nconst D=', 1)
out = os.path.join(R, "bateria50.html"); open(out, "w", encoding="utf-8").write(HTML); print(out)
