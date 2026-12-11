"""
================================================================================
 MÓDULO 5B: CONSTRUCTOR DE REPORTES CONSOLIDADOS (JSON / HTML)
================================================================================
 Toma los resultados de los escenarios (ScenarioResult) y produce:
 - Un resumen ejecutivo con conteo por severidad y estado
 - Exportación a JSON estructurado
 - Exportación a un informe HTML autocontenido (sin dependencias externas)
================================================================================
"""

import os
import json
import html
import datetime
from typing import Any, Dict, List

from .scenarios import ScenarioResult, SEVERITY_RANK


# Paleta de color por severidad para el informe HTML
SEVERITY_COLORS = {
    "CRÍTICO": "#b00020",
    "ALTO": "#e65100",
    "MEDIO": "#f9a825",
    "BAJO": "#2e7d32",
    "INFO": "#1565c0",
}


class AuditReport:
    """
    Consolida hallazgos de múltiples escenarios y los exporta a JSON/HTML.
    """

    def __init__(self, target: str, scenario_results: List[ScenarioResult],
                 environment: Dict[str, Any] = None, tools: Dict[str, Any] = None):
        self.target = target
        self.scenario_results = scenario_results
        self.environment = environment or {}
        self.tools = tools or {}
        self.generated_at = datetime.datetime.now().isoformat(timespec="seconds")

    # ------------------------------------------------------------------ #
    #  Agregaciones
    # ------------------------------------------------------------------ #
    def all_findings(self) -> List[Dict[str, Any]]:
        findings = []
        for scenario in self.scenario_results:
            for f in scenario.findings:
                findings.append(f.to_dict())
        findings.sort(key=lambda x: SEVERITY_RANK.get(x["severity"], 99))
        return findings

    def severity_counts(self) -> Dict[str, int]:
        counts = {sev: 0 for sev in SEVERITY_RANK}
        for f in self.all_findings():
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        return counts

    def vulnerability_counts(self) -> Dict[str, int]:
        """Cuenta sólo hallazgos con estado VULNERABLE por severidad."""
        counts = {sev: 0 for sev in SEVERITY_RANK}
        for f in self.all_findings():
            if f["status"] == "VULNERABLE":
                counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        return counts

    def risk_score(self) -> int:
        """
        Puntaje de riesgo agregado ponderado por severidad (sólo VULNERABLE).
        CRÍTICO=40, ALTO=20, MEDIO=10, BAJO=3, INFO=0.
        """
        weights = {"CRÍTICO": 40, "ALTO": 20, "MEDIO": 10, "BAJO": 3, "INFO": 0}
        score = 0
        for f in self.all_findings():
            if f["status"] == "VULNERABLE":
                score += weights.get(f["severity"], 0)
        return score

    def executive_summary(self) -> Dict[str, Any]:
        vuln_counts = self.vulnerability_counts()
        total_vulns = sum(vuln_counts.values())
        return {
            "target": self.target,
            "generated_at": self.generated_at,
            "scenarios_run": len(self.scenario_results),
            "total_findings": len(self.all_findings()),
            "total_vulnerabilities": total_vulns,
            "vulnerabilities_by_severity": vuln_counts,
            "all_findings_by_severity": self.severity_counts(),
            "risk_score": self.risk_score(),
        }

    # ------------------------------------------------------------------ #
    #  Exportación JSON
    # ------------------------------------------------------------------ #
    def to_dict(self) -> Dict[str, Any]:
        return {
            "executive_summary": self.executive_summary(),
            "environment": self.environment,
            "tools": self.tools,
            "scenarios": [s.to_dict() for s in self.scenario_results],
            "findings": self.all_findings(),
        }

    def export_json(self, output_path: str) -> str:
        data = self.to_dict()
        with open(output_path, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, ensure_ascii=False)
        return output_path

    # ------------------------------------------------------------------ #
    #  Exportación HTML
    # ------------------------------------------------------------------ #
    def export_html(self, output_path: str) -> str:
        summary = self.executive_summary()
        findings = self.all_findings()

        # Tarjetas de severidad
        sev_cards = ""
        for sev, count in summary["vulnerabilities_by_severity"].items():
            color = SEVERITY_COLORS.get(sev, "#555")
            sev_cards += (
                f'<div class="card" style="border-top:4px solid {color}">'
                f'<div class="card-count" style="color:{color}">{count}</div>'
                f'<div class="card-label">{html.escape(sev)}</div></div>'
            )

        # Filas de hallazgos
        rows = ""
        for f in findings:
            color = SEVERITY_COLORS.get(f["severity"], "#555")
            status_badge = self._status_badge(f["status"])
            rows += f"""
            <tr>
                <td><span class="sev" style="background:{color}">{html.escape(f['severity'])}</span></td>
                <td>{status_badge}</td>
                <td><code>{html.escape(f['check_id'])}</code></td>
                <td>{html.escape(f['title'])}</td>
                <td>{html.escape(f['category'])}{self._cwe_tag(f.get('cwe'))}</td>
                <td>{html.escape(f['description'])}
                    {self._evidence_block(f.get('evidence'))}
                    {self._reco_block(f.get('recommendation'))}</td>
            </tr>"""

        # Sección de entorno
        env_rows = ""
        os_info = self.environment.get("os", {})
        svc = self.environment.get("service_account", {})
        py = self.environment.get("python", {})
        env_items = {
            "Sistema operativo": f"{os_info.get('system', '-')} ({os_info.get('machine', '-')})",
            "Python": py.get("version", "-"),
            "Usuario del servicio": svc.get("username", "-"),
            "¿Corre como root/admin?": str(svc.get("is_root", "-")),
        }
        for k, v in env_items.items():
            env_rows += f"<tr><th>{html.escape(k)}</th><td>{html.escape(str(v))}</td></tr>"

        # Herramientas
        tools_available = ", ".join(self.tools.get("available", [])) or "-"
        tools_missing = ", ".join(self.tools.get("missing", [])) or "-"

        doc = self._HTML_TEMPLATE.format(
            target=html.escape(self.target),
            generated_at=html.escape(self.generated_at),
            risk_score=summary["risk_score"],
            total_vulns=summary["total_vulnerabilities"],
            total_findings=summary["total_findings"],
            scenarios_run=summary["scenarios_run"],
            sev_cards=sev_cards,
            rows=rows,
            env_rows=env_rows,
            tools_available=html.escape(tools_available),
            tools_missing=html.escape(tools_missing),
        )

        with open(output_path, "w", encoding="utf-8") as fh:
            fh.write(doc)
        return output_path

    # -- Helpers de render ---------------------------------------------------
    @staticmethod
    def _status_badge(status: str) -> str:
        colors = {"VULNERABLE": "#b00020", "OK": "#2e7d32", "INFO": "#1565c0", "ERROR": "#555"}
        c = colors.get(status, "#555")
        return f'<span class="status" style="background:{c}">{html.escape(status)}</span>'

    @staticmethod
    def _cwe_tag(cwe) -> str:
        if not cwe:
            return ""
        return f'<br><span class="cwe">{html.escape(cwe)}</span>'

    @staticmethod
    def _evidence_block(evidence) -> str:
        if not evidence:
            return ""
        return f'<div class="evidence"><strong>Evidencia:</strong> <code>{html.escape(str(evidence))}</code></div>'

    @staticmethod
    def _reco_block(reco) -> str:
        if not reco:
            return ""
        return f'<div class="reco"><strong>Recomendación:</strong> {html.escape(str(reco))}</div>'

    _HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Informe de Auditoría QA/Seguridad — {target}</title>
<style>
  * {{ box-sizing: border-box; }}
  body {{ font-family: -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif;
         margin: 0; background: #f4f6f8; color: #1a1a1a; }}
  header {{ background: #0d1b2a; color: #fff; padding: 24px 32px; }}
  header h1 {{ margin: 0 0 4px; font-size: 22px; }}
  header .meta {{ font-size: 13px; opacity: .8; }}
  .container {{ max-width: 1100px; margin: 0 auto; padding: 24px 32px; }}
  .cards {{ display: flex; gap: 12px; flex-wrap: wrap; margin: 16px 0 8px; }}
  .card {{ background: #fff; border-radius: 8px; padding: 16px 20px; flex: 1; min-width: 120px;
          box-shadow: 0 1px 3px rgba(0,0,0,.1); text-align: center; }}
  .card-count {{ font-size: 28px; font-weight: 700; }}
  .card-label {{ font-size: 12px; text-transform: uppercase; letter-spacing: .05em; color: #555; }}
  .riskbar {{ display: flex; gap: 16px; margin: 16px 0; flex-wrap: wrap; }}
  .riskbox {{ background: #fff; border-radius: 8px; padding: 16px 20px; box-shadow: 0 1px 3px rgba(0,0,0,.1); }}
  .riskbox .num {{ font-size: 24px; font-weight: 700; }}
  h2 {{ font-size: 17px; margin: 28px 0 12px; border-left: 4px solid #0d1b2a; padding-left: 10px; }}
  table {{ width: 100%; border-collapse: collapse; background: #fff; border-radius: 8px; overflow: hidden;
          box-shadow: 0 1px 3px rgba(0,0,0,.08); }}
  th, td {{ padding: 10px 12px; text-align: left; font-size: 13px; vertical-align: top; border-bottom: 1px solid #eee; }}
  thead th {{ background: #0d1b2a; color: #fff; font-size: 12px; text-transform: uppercase; }}
  .sev, .status {{ color: #fff; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 600; white-space: nowrap; }}
  .cwe {{ font-size: 11px; color: #777; }}
  .evidence {{ margin-top: 6px; font-size: 12px; background: #fafafa; padding: 6px 8px; border-radius: 4px; }}
  .reco {{ margin-top: 6px; font-size: 12px; color: #2e4d2e; }}
  code {{ background: #f0f0f0; padding: 1px 4px; border-radius: 3px; font-size: 12px; }}
  .envtable th {{ background: #f0f3f6; color: #333; width: 240px; }}
  footer {{ text-align: center; font-size: 12px; color: #888; padding: 24px; }}
  .disclaimer {{ background: #fff3cd; border: 1px solid #ffe69c; border-radius: 8px; padding: 12px 16px;
                font-size: 12px; margin: 16px 0; }}
</style>
</head>
<body>
<header>
  <h1>Informe de Auditoría QA / Seguridad</h1>
  <div class="meta">Objetivo: <strong>{target}</strong> &nbsp;•&nbsp; Generado: {generated_at}</div>
</header>
<div class="container">

  <div class="disclaimer">
    <strong>Uso educativo y controlado.</strong> Este informe se generó sobre un laboratorio local
    diseñado con fines de aprendizaje de QA y seguridad defensiva. No debe utilizarse contra sistemas
    sin autorización explícita.
  </div>

  <div class="riskbar">
    <div class="riskbox"><div class="num">{risk_score}</div><div>Puntaje de riesgo</div></div>
    <div class="riskbox"><div class="num">{total_vulns}</div><div>Vulnerabilidades</div></div>
    <div class="riskbox"><div class="num">{total_findings}</div><div>Hallazgos totales</div></div>
    <div class="riskbox"><div class="num">{scenarios_run}</div><div>Escenarios ejecutados</div></div>
  </div>

  <h2>Vulnerabilidades por severidad</h2>
  <div class="cards">{sev_cards}</div>

  <h2>Detalle de hallazgos</h2>
  <table>
    <thead>
      <tr><th>Severidad</th><th>Estado</th><th>ID</th><th>Título</th><th>Categoría</th><th>Descripción</th></tr>
    </thead>
    <tbody>{rows}</tbody>
  </table>

  <h2>Diagnóstico del entorno</h2>
  <table class="envtable">
    <tbody>
      {env_rows}
      <tr><th>Herramientas disponibles</th><td>{tools_available}</td></tr>
      <tr><th>Herramientas ausentes</th><td>{tools_missing}</td></tr>
    </tbody>
  </table>

</div>
<footer>Generado por QA Agent — Módulo 5 (Orquestador) · Laboratorio educativo CTF</footer>
</body>
</html>"""
