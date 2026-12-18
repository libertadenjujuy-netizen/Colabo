"""Vista estatica (sin JavaScript) para los reportes de auditoria: va dentro de <noscript>."""
from html import escape as e

def fallback(d):
    o = ['<noscript><div style="margin:14px 20px"><p><b>JavaScript no está disponible en este visor: se muestra la vista estática (sin filtros). Abrila en Chrome para tener filtros.</b></p>']
    o.append('<table border="1" cellpadding="4" style="border-collapse:collapse;width:100%;background:#fff"><tr><th>Archivo</th><th>Riesgo</th><th>Patrones</th><th>Valores encontrados</th><th>Permisos excesivos</th><th>Propietario</th><th>Bytes</th></tr>')
    for r in d["rows"]:
        v = "<br>".join(e(x) for x in r.get("Valores", [])) or ("(valor no registrado por diseño del script)" if r["ContieneSecretos"] else "-")
        o.append(f'<tr><td>{e(r["Archivo"])}</td><td>{e(r["NivelRiesgo"])}</td><td>{e(r["PatronesDetectados"] or "-")}</td><td>{v}</td><td>{e(r["PermisosExcesivos"] or "-")}</td><td>{e(r["Propietario"])}</td><td>{e(str(r["TamañoBytes"]))}</td></tr>')
        o.append(f'<tr><td colspan="7"><details><summary>Detalle técnico</summary><b>Lectores (ACL):</b><br>{"<br>".join(e(x) for x in r["LectoresRegistrados"].split(" | "))}<br><b>Recomendación:</b> {e(r["Recomendacion"])}</details></td></tr>')
    o.append("</table>")
    if d.get("cov"):
        o.append('<h3>Capacidades del script</h3><table border="1" cellpadding="4" style="border-collapse:collapse"><tr><th>Grupo</th><th>Capacidad</th><th>Ejercitada</th><th>Evidencia</th></tr>')
        for a, b, c in d["cov"]: o.append(f'<tr><td>{e(a)}</td><td>{e(b)}</td><td>{"Sí" if c else "No"}</td><td>{e(", ".join(c)) if c else "-"}</td></tr>')
        o.append("</table>")
    for r in d["runs"]: o.append(f'<h4>Consola: {e(r["tag"])} ({e(r["base"])}) código {r["rc"]}</h4><pre style="white-space:pre-wrap">{e(r["console"])}</pre>')
    o.append("</div></noscript>")
    return "".join(o)
