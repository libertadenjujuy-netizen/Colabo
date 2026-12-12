"""Genera bateria50.xlsx desde reportes/bateria50_completa.json y bateria50.json.
Uso: python -m qa_agent.benchmarks.planilla"""
import json, os
from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment
from openpyxl.utils import get_column_letter

R = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reportes")
full = json.load(open(os.path.join(R, "bateria50_completa.json"), encoding="utf-8"))
res = json.load(open(os.path.join(R, "bateria50.json"), encoding="utf-8"))
RED, GRN, YEL, HDR = (PatternFill("solid", fgColor=c) for c in ("F8CBAD", "C6E0B4", "FFE699", "1F3864"))

def sheet(wb, title, head, rows, widths):
    ws = wb.create_sheet(title)
    ws.append(head)
    for c in ws[1]:
        c.font = Font(bold=True, color="FFFFFF"); c.fill = HDR; c.alignment = Alignment(wrap_text=True, vertical="center")
    for r in rows: ws.append(r)
    for i, w in enumerate(widths, 1): ws.column_dimensions[get_column_letter(i)].width = w
    for row in ws.iter_rows(min_row=2):
        for c in row: c.alignment = Alignment(wrap_text=True, vertical="top")
    ws.freeze_panes = "A2"; ws.auto_filter.ref = ws.dimensions
    return ws

wb = Workbook(); wb.remove(wb.active)
J = lambda x: json.dumps(x, ensure_ascii=False)
rows = []
for i, c in enumerate(full, 1):
    d = c["definicion"]; p = d["probes"][0]
    ms = c["ms"]
    rows.append([i, c["id"], d["name"], f"L{c['nivel']}", c["grupo"], d["cwe"], d["endpoint"], p.get("method", d["http_method"]),
                 J({k: p[k] for k in ("params", "data", "headers", "cookies", "upload_file", "canary_format") if k in p}),
                 J(d["qa_pass_criteria"]), c["esperado"], *c["veredictos"], "sí" if len(set(c["veredictos"])) > 1 else "no",
                 "sí" if c["veredictos"][0] == c["esperado"] else "NO", J(c["status"][0]),
                 round(min(ms), 1), round(sum(ms) / len(ms), 1), round(max(ms), 1), c["evidencia"], d["rule_to_verify"]])
ws = sheet(wb, "Casos", ["#", "ID", "Nombre", "Nivel", "Grupo", "CWE", "Endpoint", "Método", "Sonda (params, cookies, headers)", "Criterios",
    "Esperado", "Pasada 1", "Pasada 2", "Pasada 3", "Inestable", "Coincide", "HTTP", "ms mín", "ms prom", "ms máx", "Evidencia", "Regla"],
    rows, [4, 38, 34, 6, 9, 10, 16, 8, 50, 50, 18, 18, 18, 18, 9, 9, 10, 8, 8, 8, 60, 50])
for row in ws.iter_rows(min_row=2):
    row[15].fill = GRN if row[15].value == "sí" else RED
    for k in (11, 12, 13):
        v = row[k].value
        row[k].fill = GRN if v == "CONTROL_EFECTIVO" else RED if v == "CONTROL_FALLIDO" else YEL
rows = []
for c in full:
    for n, r in enumerate(c["reps"], 1):
        for a in r["attempts"]:
            rows.append([c["id"], f"L{c['nivel']}", c["grupo"], n, a["probe_id"], r["overall_status"], a["control_status"], a["http_status"],
                         a["elapsed_ms"], a["canary_token"], r["attempts_used"], r["defect_count"], a["evidence"], a["note"]])
sheet(wb, "Pasadas", ["Caso", "Nivel", "Grupo", "Pasada", "Sonda", "Estado caso", "Control sonda", "HTTP", "ms", "Canario", "Intentos", "Defectos", "Evidencia", "Nota"],
      rows, [38, 6, 9, 7, 24, 18, 18, 7, 9, 22, 8, 8, 70, 50])
ws = wb.create_sheet("Resumen", 0)
for k, v in [("Repeticiones", res["reps"]), ("Casos", res["total"]), ("Coinciden con lo esperado", res["coinciden"]),
             ("Falsos aprobados", J(res["falsos_aprobados"])), ("Falsos fallidos", J(res["falsos_fallidos"])),
             ("ERROR_EJECUCION", J(res["error_ejecucion"])), ("Inestables", J(res["inestables"])),
             ("ms mediana por sonda", round(res["ms_mediana"], 1)), ("ms p95", round(res["ms_p95"], 1)), ("ms máx", round(res["ms_max"], 1)),
             ("Duración pasadas lab (s)", J(res["wall_s"]["lab"])), ("Duración pasadas fixture (s)", J(res["wall_s"]["fixture"])),
             ("Receptor caído (L4)", J(res["receptor_caido"]))]:
    ws.append([k, v])
for c in ws["A"]: c.font = Font(bold=True)
ws.column_dimensions["A"].width = 32; ws.column_dimensions["B"].width = 110
out = os.path.join(R, "bateria50.xlsx"); wb.save(out); print(out)
