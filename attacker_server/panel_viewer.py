#!/usr/bin/env python3
"""
============================================================
 PANEL DE VISUALIZACION — CTF Lab / Colegio Jujuy
 Agrupa las capturas del C2 por matriculado (username) y
 despliega credenciales + info en dropdowns.

 Uso:
   python3 panel_viewer.py                          # lee captured_data.json
   python3 panel_viewer.py --json ruta.json --out panel.html
============================================================
"""
import argparse
import html
import json
import os
from collections import defaultdict

CSS = """
* { box-sizing: border-box; margin: 0; padding: 0; }
body { font-family: 'Courier New', monospace; background: #0a0a0a; color: #00ff41; padding: 20px; }
h1 { color: #e94560; margin-bottom: 6px; font-size: 24px; }
.sub { color: #666; margin-bottom: 20px; }
.stats { display: flex; gap: 16px; margin-bottom: 20px; flex-wrap: wrap; }
.stat { background: #111; border: 1px solid #333; padding: 12px 22px; border-radius: 8px; text-align: center; }
.stat .num { font-size: 30px; font-weight: bold; color: #e94560; }
.stat .lbl { font-size: 11px; color: #888; }
#busca { width: 100%; max-width: 480px; padding: 10px 14px; background: #111; border: 1px solid #333;
  border-radius: 8px; color: #00ff41; font-family: inherit; font-size: 14px; margin-bottom: 20px; }
.card { background: #111; border: 1px solid #2a2a2a; border-radius: 8px; margin-bottom: 10px; overflow: hidden; }
.card summary { cursor: pointer; padding: 14px 18px; display: flex; gap: 12px; align-items: center; flex-wrap: wrap; }
.card summary:hover { background: #161616; }
.card .u { font-size: 17px; font-weight: bold; color: #f5a623; }
.card .n { color: #666; font-size: 12px; }
.ok { background: #0d3320; color: #00ff41; border: 1px solid #00ff41; padding: 2px 10px; border-radius: 12px; font-size: 11px; }
.bad { background: #33121a; color: #e94560; border: 1px solid #e94560; padding: 2px 10px; border-radius: 12px; font-size: 11px; }
.kind { color: #555; font-size: 11px; }
.cap { border-top: 1px solid #222; padding: 12px 18px; }
.cap-head { color: #888; font-size: 12px; margin-bottom: 8px; display: flex; gap: 10px; align-items: center; }
table.info { width: 100%; border-collapse: collapse; }
table.info td { padding: 5px 8px; font-size: 13px; border-bottom: 1px solid #1a1a1a; vertical-align: top; }
table.info td:first-child { color: #888; width: 130px; white-space: nowrap; }
.pw { color: #e94560; font-weight: bold; word-break: break-all; }
.ua { color: #777; word-break: break-all; font-size: 11px; }
.vacio { color: #555; padding: 30px; text-align: center; }
"""

JS = """
function filtra() {
  var q = document.getElementById('busca').value.toLowerCase();
  document.querySelectorAll('.card').forEach(function (c) {
    c.style.display = c.dataset.user.indexOf(q) !== -1 ? '' : 'none';
  });
}
"""

# Códigos de origen (modo camuflaje) -> labels legibles
_KINDS = {"s": "server", "f": "browser_form", "c": "browser_cookie"}


def _kind_of(c):
    """Extrae el kind: top-level, extra.kind o extra.k (camuflaje)."""
    k = c.get("kind")
    if not k:
        extra = c.get("extra") or {}
        k = extra.get("kind") or extra.get("k")
    k = k or "server"
    return _KINDS.get(k, k)


def build_panel(captured):
    """Construye el HTML del panel agrupado por usuario."""
    groups = defaultdict(list)
    for c in captured.get("credentials", []):
        u = (c.get("username") or "(sin usuario)").strip()
        groups[u].append(c)

    total = sum(len(v) for v in groups.values())
    validos = sum(1 for v in groups.values() for c in v if c.get("response_code") == 302)

    def sort_key(item):
        lst = item[1]
        tiene_valido = 0 if any(c.get("response_code") == 302 for c in lst) else 1
        last = max((c.get("timestamp") or "") for c in lst)
        return (tiene_valido, last)

    orden = sorted(groups.items(), key=sort_key, reverse=True)

    cards = []
    for user, lst in orden:
        tiene_valido = any(c.get("response_code") == 302 for c in lst)
        badge = ("<span class='ok'>CREDENCIAL VALIDA</span>" if tiene_valido
                 else "<span class='bad'>SOLO FALLOS</span>")
        rows = []
        for c in sorted(lst, key=lambda x: x.get("timestamp") or "", reverse=True):
            code = c.get("response_code", "")
            if code == 302:
                code_badge = "<span class='ok'>302 LOGIN OK</span>"
            elif code:
                code_badge = f"<span class='bad'>{html.escape(str(code))}</span>"
            else:
                code_badge = ""
            rows.append(
                "<div class='cap'>"
                f"<div class='cap-head'>{html.escape(str(c.get('timestamp',''))[:19])} "
                f"{code_badge} <span class='kind'>{html.escape(_kind_of(c))}</span></div>"
                "<table class='info'>"
                f"<tr><td>Password</td><td class='pw'>{html.escape(str(c.get('password','')))}</td></tr>"
                f"<tr><td>SessionID</td><td>{html.escape(str(c.get('sessionid','') or '-'))}</td></tr>"
                f"<tr><td>IP</td><td>{html.escape(str(c.get('victim_ip','')))}</td></tr>"
                f"<tr><td>User-Agent</td><td class='ua'>{html.escape(str(c.get('user_agent','')))}</td></tr>"
                "</table></div>"
            )
        cards.append(
            f"<details class='card' data-user='{html.escape(user.lower())}'>"
            f"<summary><span class='u'>{html.escape(user)}</span> "
            f"<span class='n'>{len(lst)} captura(s)</span> {badge}</summary>"
            f"{''.join(rows)}</details>"
        )

    if not cards:
        cards = ["<div class='vacio'>Sin capturas aun...</div>"]

    return f"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Panel por Matriculado — C2</title>
<style>{CSS}</style>
</head>
<body>
<h1>🎯 Panel por Matriculado — C2</h1>
<p class="sub">Capturas agrupadas por usuario · dropdown = credenciales e info ·
<a href="/" style="color:#00ff41">panel crudo</a></p>
<div class="stats">
  <div class="stat"><div class="num">{len(groups)}</div><div class="lbl">MATRICULADOS</div></div>
  <div class="stat"><div class="num">{total}</div><div class="lbl">CAPTURAS</div></div>
  <div class="stat"><div class="num">{validos}</div><div class="lbl">CREDENCIALES VALIDAS</div></div>
</div>
<input id="busca" type="text" placeholder="Buscar matriculado..." oninput="filtra()">
{''.join(cards)}
<script>{JS}</script>
</body>
</html>"""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", default="captured_data.json")
    ap.add_argument("--out", default="panel.html")
    args = ap.parse_args()
    if not os.path.exists(args.json):
        raise SystemExit(f"[!] No existe {args.json}")
    with open(args.json, encoding="utf-8") as f:
        captured = json.load(f)
    html_out = build_panel(captured)
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(html_out)
    print(f"[+] Panel generado: {args.out} ({len(html_out)} bytes)")


if __name__ == "__main__":
    main()