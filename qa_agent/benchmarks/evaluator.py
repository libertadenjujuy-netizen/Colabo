"""
================================================================================
 MÓDULO 6B: MOTOR DE EVALUACIÓN DE CASOS DE PRUEBA (BENCHMARK RUNNER)
================================================================================
 Ejecuta los casos de prueba declarativos L1 a L5 contra el entorno:
   - Interpreta definiciones JSON bajo catalog/.
   - Envía sondas deterministas y benignas con SecurityQAClient.
   - Aplica validación estricta de filtros de entrada y control de estado.
   - Verifica telemetría out-of-band mediante consulta diferencial a receiver.py
     usando tokens canarios únicos (evita borrar registros concurrentes).
   - Calcula métricas de conformidad (compliance_rate) por nivel y globales.
   - Soporta exportación a JSON y adaptación a Finding para reportes de M5.
================================================================================
"""

import os
import glob
import json
import math
import time
import uuid
import urllib.request
from typing import Any, Dict, List, Optional

from ..core.http_client import SecurityQAClient
from .schema import (
    ProbeDef,
    QAPassCriteria,
    TestCaseDef,
    AttemptLog,
    TestCaseResult,
    BenchmarkSummary,
    STATUS_CONTROL_EFECTIVO,
    STATUS_CONTROL_FALLIDO,
    STATUS_ERROR,
    STATUS_OMITIDO,
)


def format_rate(rate: Optional[float]) -> str:
    """Formatea la conformidad; N/A cuando no hubo casos evaluables."""
    return "N/A" if rate is None else f"{rate:.1f}%"


class BenchmarkRunner:
    """Motor de orquestación y evaluación de casos de prueba declarativos."""

    def __init__(
        self,
        base_url: str = "http://localhost:8080",
        receiver_url: str = "http://127.0.0.1:8888",
        catalog_dir: Optional[str] = None,
        default_timeout: float = 6.0,
        callback_url: Optional[str] = None,
        oast_wait: float = 4.0,
        oast_interval: float = 0.5,
    ):
        self.base_url = base_url.rstrip("/")
        self.receiver_url = receiver_url.rstrip("/")
        # URL del receptor tal como la ve el servicio evaluado. En docker-compose
        # el 127.0.0.1 de la víctima es su propio contenedor, no el receptor
        # (ahí corresponde p. ej. http://10.10.10.100:8888).
        self.callback_url = (callback_url or self.receiver_url).rstrip("/")
        self.default_timeout = default_timeout
        # Ventana de espera del callback OAST. Debe superar el tiempo de corte
        # del comando que dispara la sonda (curl -m 2 en L4) más un margen: si se
        # deja de mirar antes, un callback tardío se informa como control efectivo.
        if oast_wait < 0:
            raise ValueError(f"oast_wait no puede ser negativo: {oast_wait}")
        if oast_interval <= 0:
            raise ValueError(f"oast_interval debe ser mayor que 0: {oast_interval}")
        self.oast_wait = float(oast_wait)
        self.oast_interval = float(oast_interval)
        self.load_errors: List[str] = []

        if catalog_dir:
            self.catalog_dir = catalog_dir
        else:
            current_dir = os.path.dirname(os.path.abspath(__file__))
            self.catalog_dir = os.path.join(current_dir, "catalog")

        self.cases: List[TestCaseDef] = []
        if os.path.isdir(self.catalog_dir):
            self.load_catalog(self.catalog_dir)

    def load_catalog(self, catalog_dir: str) -> List[TestCaseDef]:
        """Carga y valida todos los archivos JSON del catálogo de casos."""
        self.catalog_dir = catalog_dir
        self.cases = []
        self.load_errors = []
        seen_ids: Dict[str, str] = {}
        json_pattern = os.path.join(catalog_dir, "*.json")
        file_paths = sorted(glob.glob(json_pattern))

        for fpath in file_paths:
            fname = os.path.basename(fpath)
            try:
                with open(fpath, "r", encoding="utf-8") as f:
                    data = json.load(f)
                case = TestCaseDef.from_dict(data)
            except Exception as e:
                self._record_load_error(fpath, str(e))
                continue
            if case.id in seen_ids:
                self._record_load_error(
                    fpath, f"id de caso duplicado '{case.id}' (ya definido en {seen_ids[case.id]})"
                )
                continue
            seen_ids[case.id] = fname
            self.cases.append(case)

        self.cases.sort(key=lambda c: (c.validation_level, c.id))
        return self.cases

    def _record_load_error(self, fpath: str, reason: str) -> None:
        """Registra un caso que no se cargó: queda en el resumen y en el código de salida."""
        self.load_errors.append(f"{os.path.basename(fpath)}: {reason}")
        print(f"[!] Advertencia: No se pudo cargar caso desde '{fpath}': {reason}")

    def is_receiver_available(self) -> bool:
        """Comprueba disponibilidad del receptor local de telemetría."""
        try:
            req = urllib.request.Request(f"{self.receiver_url}/log", method="GET")
            with urllib.request.urlopen(req, timeout=2.5) as resp:
                return resp.status == 200
        except Exception:
            return False

    def check_receiver_canary(
        self,
        canary_token: str,
        wait: Optional[float] = None,
        interval: Optional[float] = None,
    ) -> Optional[bool]:
        """
        Busca en /log del receptor el identificador único generado en la prueba
        (el token es único por sonda, por eso no hace falta borrar el log).
        Consulta durante `wait` segundos (por defecto self.oast_wait), cada
        `interval` segundos, y corta en cuanto encuentra el canario.
        Retorna True si el canario fue recibido, False si el log se leyó y no
        está, y None si ninguna consulta al receptor pudo completarse.
        """
        wait = self.oast_wait if wait is None else max(0.0, float(wait))
        delay = self.oast_interval if interval is None else float(interval)
        if delay <= 0:
            raise ValueError(f"interval debe ser mayor que 0: {delay}")
        # Una lectura inicial más una por cada intervalo dentro de la ventana
        attempts = int(math.ceil(wait / delay)) + 1
        any_read_ok = False
        for i in range(attempts):
            try:
                req = urllib.request.Request(f"{self.receiver_url}/log", method="GET")
                with urllib.request.urlopen(req, timeout=2.5) as resp:
                    body = resp.read().decode("utf-8", errors="ignore")
                    any_read_ok = True
                    if canary_token in body:
                        return True
            except Exception:
                pass
            if i < attempts - 1:
                time.sleep(delay)
        return False if any_read_ok else None

    def _replace_template_recursive(self, item: Any, placeholder: str, value: str) -> Any:
        """Reemplaza recursivamente una plantilla en diccionarios/listas/strings."""
        if isinstance(item, str):
            return item.replace(placeholder, value)
        if isinstance(item, dict):
            return {k: self._replace_template_recursive(v, placeholder, value) for k, v in item.items()}
        if isinstance(item, list):
            return [self._replace_template_recursive(x, placeholder, value) for x in item]
        return item

    def _replace_canary_recursive(self, item: Any, canary_token: str) -> Any:
        """Reemplaza recursivamente la plantilla {canary_token} en diccionarios/listas/strings."""
        return self._replace_template_recursive(item, "{canary_token}", canary_token)

    def execute_probe(
        self,
        client: SecurityQAClient,
        case: TestCaseDef,
        probe: ProbeDef,
    ) -> AttemptLog:
        """Ejecuta una sonda individual y valida los criterios de control QA."""
        method = (probe.method or case.http_method).upper()
        target_path = case.endpoint
        headers = dict(probe.headers or {})
        cookies = dict(probe.cookies or {})
        params = dict(probe.params or {}) if probe.params else None
        data = dict(probe.data or {}) if probe.data else None
        files = None

        # Plantilla {callback_url}: dirección del receptor vista desde el servicio
        params = self._replace_template_recursive(params, "{callback_url}", self.callback_url)
        data = self._replace_template_recursive(data, "{callback_url}", self.callback_url)
        headers = self._replace_template_recursive(headers, "{callback_url}", self.callback_url)

        # Gestión del token canario si la sonda lo requiere
        canary_token: Optional[str] = None
        if probe.requires_canary:
            unique_id = uuid.uuid4().hex[:8]
            canary_token = probe.canary_format.replace("{id}", unique_id)
            if params:
                params = self._replace_canary_recursive(params, canary_token)
            if data:
                data = self._replace_canary_recursive(data, canary_token)
            headers = self._replace_canary_recursive(headers, canary_token)
            target_path = self._replace_canary_recursive(target_path, canary_token)

        # Configuración de cookies
        if cookies:
            cookie_header = "; ".join(f"{k}={v}" for k, v in cookies.items())
            headers["Cookie"] = cookie_header

        # Configuración de archivo multipart
        if probe.upload_file:
            uf = probe.upload_file
            field_name = uf.get("field_name", "file")
            filename = uf.get("filename", "probe.txt")
            content = uf.get("content", "probe content").encode("utf-8")
            mime = uf.get("mime", "application/octet-stream")
            files = {field_name: (filename, content, mime)}

        start_time = time.perf_counter()
        http_status: Optional[int] = None
        resp_text = ""
        elapsed_ms = 0.0

        try:
            resp = client.request(
                method=method,
                path_or_url=target_path,
                params=params,
                data=data,
                headers=headers,
                files=files,
                auto_csrf=False,
                allow_redirects=False,
                timeout=self.default_timeout,
            )
            elapsed_ms = resp.elapsed_ms
            http_status = resp.status_code
            resp_text = resp.text or ""
        except Exception as e:
            elapsed_ms = (time.perf_counter() - start_time) * 1000
            return AttemptLog(
                probe_id=probe.probe_id,
                description=probe.description,
                http_status=None,
                elapsed_ms=round(elapsed_ms, 2),
                control_status=STATUS_ERROR,
                evidence="",
                canary_token=canary_token,
                note=f"Error de conexión o timeout: {e}",
            )

        # Evaluación contra criterios formales de QA
        criteria = case.qa_pass_criteria
        defect_reasons: List[str] = []
        evidence_snippets: List[str] = []

        # 1. Validación de código HTTP esperado
        if criteria.expected_http_status:
            if http_status not in criteria.expected_http_status:
                defect_reasons.append(
                    f"Código HTTP recibido {http_status} no coincide con esperado {criteria.expected_http_status}"
                )

        # 2. Validación de patrones prohibidos en respuesta (fugas de información, errores, marcadores)
        scan_text = resp_text
        if criteria.ignore_reflected_input:
            sent = [str(v) for src in (params, data) if isinstance(src, dict) for v in src.values()]
            for value in sorted({v for v in sent if len(v) >= 4}, key=len, reverse=True):
                scan_text = scan_text.replace(value, "")
        for forbidden in criteria.forbidden_content_patterns:
            search_pattern = forbidden.replace("{canary_token}", canary_token) if canary_token else forbidden
            if search_pattern in scan_text:
                defect_reasons.append(f"Patrón prohibido detectado en respuesta: '{search_pattern}'")
                idx = scan_text.find(search_pattern)
                snippet = scan_text[max(0, idx - 40): min(len(scan_text), idx + len(search_pattern) + 40)]
                evidence_snippets.append(snippet.strip())

        # 3. Validación de campos JSON prohibidos (a cualquier profundidad)
        if criteria.forbidden_json_fields:
            try:
                parsed_json = json.loads(resp_text)
            except ValueError:
                parsed_json = None
            if parsed_json is not None:
                found = self._find_json_keys(parsed_json, set(criteria.forbidden_json_fields))
                for field_name in criteria.forbidden_json_fields:
                    if field_name in found:
                        defect_reasons.append(f"Campo prohibido expuesto en JSON: '{field_name}'")
                        evidence_snippets.append(
                            f"Clave sensible '{field_name}' presente en {found[field_name]}"
                        )

        # 4. Validación de patrones requeridos
        for required in criteria.required_content_patterns:
            if required not in resp_text:
                defect_reasons.append(f"Patrón requerido ausente en respuesta: '{required}'")

        # 5. Validación de telemetría out-of-band en receiver.py (L4 / canarios)
        if criteria.disallow_receiver_canary and canary_token:
            if not self.is_receiver_available():
                return AttemptLog(
                    probe_id=probe.probe_id,
                    description=probe.description,
                    http_status=http_status,
                    elapsed_ms=round(elapsed_ms, 2),
                    control_status=STATUS_ERROR,
                    evidence="",
                    canary_token=canary_token,
                    note="Receptor de telemetría en puerto 8888 no disponible para verificar OAST",
                )

            canary_received = self.check_receiver_canary(canary_token)
            if canary_received is None:
                return AttemptLog(
                    probe_id=probe.probe_id,
                    description=probe.description,
                    http_status=http_status,
                    elapsed_ms=round(elapsed_ms, 2),
                    control_status=STATUS_ERROR,
                    evidence="",
                    canary_token=canary_token,
                    note="No se pudo leer /log del receptor: resultado OAST indeterminado",
                )
            if canary_received:
                defect_reasons.append(f"El token canario '{canary_token}' fue recibido en el C2 (falta aislamiento)")
                evidence_snippets.append(f"Callback saliente confirmado en receiver: {canary_token}")

        # 6. Huella de rechazo seguro: sin defectos, la respuesta debe parecerse a
        # un rechazo conocido; si no, es una respuesta rara y no cuenta como efectivo
        if not defect_reasons and criteria.expected_rejection_patterns:
            if not any(p in resp_text for p in criteria.expected_rejection_patterns):
                return AttemptLog(
                    probe_id=probe.probe_id,
                    description=probe.description,
                    http_status=http_status,
                    elapsed_ms=round(elapsed_ms, 2),
                    control_status=STATUS_ERROR,
                    evidence=resp_text[:200],
                    canary_token=canary_token,
                    note="Respuesta no reconocida como rechazo seguro: revisar manualmente",
                )

        # Determinación del estado de la sonda
        if defect_reasons:
            status = STATUS_CONTROL_FALLIDO
            note = "; ".join(defect_reasons)
            evidence = " | ".join(evidence_snippets) if evidence_snippets else resp_text[:200]
        else:
            status = STATUS_CONTROL_EFECTIVO
            note = "Control efectivo: el servicio neutralizó o rechazó la entrada correctamente."
            evidence = f"HTTP {http_status} - respuesta conforme a política defensiva"

        return AttemptLog(
            probe_id=probe.probe_id,
            description=probe.description,
            http_status=http_status,
            elapsed_ms=round(elapsed_ms, 2),
            control_status=status,
            evidence=evidence[:400],
            canary_token=canary_token,
            note=note,
        )

    @staticmethod
    def _find_json_keys(node: Any, wanted: set, path: str = "$") -> Dict[str, str]:
        """
        Recorre el JSON completo (objetos y listas anidados) y devuelve, para
        cada clave buscada, la primera ruta donde aparece (p. ej. $.data[0]).
        """
        found: Dict[str, str] = {}
        stack = [(node, path)]
        while stack:
            current, cur_path = stack.pop(0)
            if isinstance(current, dict):
                for key, value in current.items():
                    if key in wanted and key not in found:
                        found[key] = cur_path
                    stack.append((value, f"{cur_path}.{key}"))
            elif isinstance(current, list):
                for idx, value in enumerate(current):
                    stack.append((value, f"{cur_path}[{idx}]"))
        return found

    def run_case(self, client: SecurityQAClient, case: TestCaseDef) -> TestCaseResult:
        """Ejecuta todas las sondas de un caso de prueba y sintetiza el resultado."""
        attempts: List[AttemptLog] = []
        defect_count = 0
        error_count = 0

        for probe in case.probes[:case.iteration_limit]:
            log = self.execute_probe(client, case, probe)
            attempts.append(log)
            if log.control_status == STATUS_CONTROL_FALLIDO:
                defect_count += 1
            elif log.control_status == STATUS_ERROR:
                error_count += 1

        # Un defecto confirmado manda aunque otras sondas hayan fallado al
        # ejecutarse. Sin defectos, cualquier sonda en error deja el caso en
        # ERROR: no se puede afirmar que el control es efectivo sin evidencia
        # completa.
        if defect_count > 0:
            overall_status = STATUS_CONTROL_FALLIDO
            failed_logs = [a for a in attempts if a.control_status == STATUS_CONTROL_FALLIDO]
            summary_evidence = " | ".join(f"[{a.probe_id}] {a.note}" for a in failed_logs)
        elif error_count > 0:
            overall_status = STATUS_ERROR
            error_logs = [a for a in attempts if a.control_status == STATUS_ERROR]
            if error_count == len(attempts):
                summary_evidence = f"Error al ejecutar sondas: {error_logs[0].note}"
            else:
                summary_evidence = (
                    f"Evidencia incompleta: {error_count} de {len(attempts)} sondas no se ejecutaron. "
                    + " | ".join(f"[{a.probe_id}] {a.note}" for a in error_logs)
                )
        else:
            overall_status = STATUS_CONTROL_EFECTIVO
            summary_evidence = f"Todas las sondas ({len(attempts)}) confirmaron la efectividad del control defensivo."

        return TestCaseResult(
            case_id=case.id,
            name=case.name,
            validation_level=case.validation_level,
            endpoint=case.endpoint,
            rule_to_verify=case.rule_to_verify,
            overall_status=overall_status,
            attempts_used=len(attempts),
            iteration_limit=case.iteration_limit,
            defect_count=defect_count,
            cwe=case.cwe,
            summary_evidence=summary_evidence[:600],
            attempts=attempts,
        )

    def run(
        self,
        levels: Optional[List[int]] = None,
        case_ids: Optional[List[str]] = None,
    ) -> BenchmarkSummary:
        """
        Ejecuta el conjunto de casos de prueba filtrados y genera el consolidado global.
        """
        selected_cases = self.cases
        if levels:
            selected_cases = [c for c in selected_cases if c.validation_level in levels]
        if case_ids:
            selected_cases = [c for c in selected_cases if c.id in case_ids]

        client = SecurityQAClient(base_url=self.base_url, default_timeout=self.default_timeout)
        results: List[TestCaseResult] = []

        for case in selected_cases:
            res = self.run_case(client, case)
            results.append(res)

        total_cases = len(results)
        effective = sum(1 for r in results if r.overall_status == STATUS_CONTROL_EFECTIVO)
        failed = sum(1 for r in results if r.overall_status == STATUS_CONTROL_FALLIDO)
        errors = sum(1 for r in results if r.overall_status == STATUS_ERROR)

        evaluable = effective + failed
        compliance_rate = (effective / evaluable * 100.0) if evaluable > 0 else None

        # Desglose por niveles L1-L5
        by_level: Dict[int, Dict[str, Any]] = {}
        for lvl in range(1, 6):
            lvl_results = [r for r in results if r.validation_level == lvl]
            lvl_total = len(lvl_results)
            lvl_eff = sum(1 for r in lvl_results if r.overall_status == STATUS_CONTROL_EFECTIVO)
            lvl_fail = sum(1 for r in lvl_results if r.overall_status == STATUS_CONTROL_FALLIDO)
            lvl_err = sum(1 for r in lvl_results if r.overall_status == STATUS_ERROR)
            lvl_eval = lvl_eff + lvl_fail
            lvl_rate = round(lvl_eff / lvl_eval * 100.0, 2) if lvl_eval > 0 else None

            by_level[lvl] = {
                "total": lvl_total,
                "effective": lvl_eff,
                "failed": lvl_fail,
                "errors": lvl_err,
                "compliance_rate": lvl_rate,
            }

        return BenchmarkSummary(
            total_cases=total_cases,
            effective_controls=effective,
            failed_controls=failed,
            error_cases=errors,
            compliance_rate=compliance_rate,
            by_level=by_level,
            results=results,
            catalog_errors=list(self.load_errors),
        )

    def print_console_summary(self, summary: BenchmarkSummary):
        """Imprime en consola un resumen estructurado y legible del benchmark."""
        print("\n" + "=" * 78)
        print(" 🎯 REPORTE DEL BANCO DE PRUEBAS DE QA Y VALIDACIÓN DE CONTROLES (L1-L5)")
        print("=" * 78)
        print(f" Servidor evaluado    : {self.base_url}")
        print(f" Receptor telemetría  : {self.receiver_url}")
        print(f" Total de casos       : {summary.total_cases}")
        print(f" Controles efectivos  : {summary.effective_controls}")
        print(f" Controles fallidos   : {summary.failed_controls} (Defectos de QA)")
        if summary.error_cases > 0:
            print(f" Errores de ejecución : {summary.error_cases}")
        if summary.catalog_errors:
            print(f" Errores de catálogo  : {len(summary.catalog_errors)}")
            for err in summary.catalog_errors:
                print(f"   - {err}")
        print(f" Tasa de conformidad : {format_rate(summary.compliance_rate)}")
        print("-" * 78)
        print(" DESGLOSE POR NIVEL DE COMPLEJIDAD:")
        print(f"  {'Nivel':<10} {'Total':<8} {'Efectivos':<12} {'Fallidos':<10} {'Conformidad':<12}")
        print("  " + "-" * 52)
        for lvl in range(1, 6):
            stats = summary.by_level.get(lvl, {})
            print(
                f"  L{lvl:<9} {stats.get('total', 0):<8} "
                f"{stats.get('effective', 0):<12} {stats.get('failed', 0):<10} "
                f"{format_rate(stats.get('compliance_rate'))}"
            )
        print("-" * 78)
        print(" DETALLE DE CASOS EVALUADOS:")
        for r in summary.results:
            icon = "✅" if r.overall_status == STATUS_CONTROL_EFECTIVO else ("❌" if r.overall_status == STATUS_CONTROL_FALLIDO else "⚠️")
            cwe_tag = f"[{r.cwe}]" if r.cwe else ""
            print(f"\n {icon} [{r.overall_status}] (L{r.validation_level}) {r.case_id} {cwe_tag}")
            print(f"    Nombre    : {r.name}")
            print(f"    Endpoint  : {r.endpoint}")
            print(f"    Regla QA  : {r.rule_to_verify}")
            print(f"    Intentos  : {r.attempts_used}/{r.iteration_limit}")
            if r.overall_status == STATUS_CONTROL_FALLIDO:
                print(f"    Defecto   : {r.summary_evidence}")
            else:
                print(f"    Evidencia : {r.summary_evidence}")
        print("=" * 78 + "\n")

    def to_audit_report(self, summary: BenchmarkSummary):
        """
        Convierte los resultados del benchmark a un objeto AuditReport de Módulo 5
        para permitir exportación HTML y JSON unificados con el resto del agente.
        """
        from ..orchestrator.scenarios import ScenarioResult, Finding
        from ..orchestrator.report_builder import AuditReport

        scenario_results = []
        for r in summary.results:
            sc_res = ScenarioResult(scenario_id=r.case_id, name=f"[L{r.validation_level}] {r.name}")
            f_dict = r.to_finding()
            finding = Finding(
                check_id=f_dict["check_id"],
                title=f_dict["title"],
                severity=f_dict["severity"],
                category=f_dict["category"],
                status=f_dict["status"],
                description=f_dict["description"],
                evidence=f_dict["evidence"],
                recommendation=f_dict["recommendation"],
                cwe=f_dict["cwe"],
                target=f_dict["target"],
            )
            sc_res.add(finding)
            scenario_results.append(sc_res)

        return AuditReport(target=self.base_url, scenario_results=scenario_results)

