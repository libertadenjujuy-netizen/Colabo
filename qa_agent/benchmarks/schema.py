"""
================================================================================
 MÓDULO 6A: ESQUEMA Y MODELOS DE DATOS PARA CASOS DE PRUEBA DE QA (L1-L5)
================================================================================
 Define los contratos de datos, criterios de aceptación de QA y contenedores
 de resultados para evaluar los controles defensivos de la aplicación.
================================================================================
"""

from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional
import json


# Estados de control estándar de QA
STATUS_CONTROL_EFECTIVO = "CONTROL_EFECTIVO"
STATUS_CONTROL_FALLIDO = "CONTROL_FALLIDO"
STATUS_ERROR = "ERROR_EJECUCION"
STATUS_OMITIDO = "OMITIDO"

_TRUE_STRINGS = {"true", "1", "yes", "si", "sí"}
_FALSE_STRINGS = {"false", "0", "no", ""}


def parse_bool(value: Any, field_name: str) -> bool:
    """
    Interpreta un booleano del catálogo JSON de forma estricta.
    bool("false") es True en Python: por eso un "false" escrito como texto
    activaba el canario. Acepta bool, 0/1 y textos conocidos; cualquier otro
    valor es un error de catálogo en lugar de adivinar.
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        norm = value.strip().lower()
        if norm in _TRUE_STRINGS:
            return True
        if norm in _FALSE_STRINGS:
            return False
    raise ValueError(f"Campo '{field_name}' no es booleano válido: {value!r}")


@dataclass
class ProbeDef:
    """Definición de una sonda (intento individual) dentro de un caso de prueba."""
    probe_id: str
    description: str
    method: Optional[str] = None          # Si es None, hereda del caso
    params: Optional[Dict[str, Any]] = None
    data: Optional[Dict[str, Any]] = None
    headers: Optional[Dict[str, str]] = None
    cookies: Optional[Dict[str, str]] = None
    upload_file: Optional[Dict[str, Any]] = None  # {"filename": str, "content": str, "mime": str}
    requires_canary: bool = False
    canary_format: str = "audit_{id}"

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "ProbeDef":
        if "probe_id" not in d:
            raise ValueError("ProbeDef requiere el campo obligatorio 'probe_id'")
        return cls(
            probe_id=str(d["probe_id"]),
            description=str(d.get("description", "")),
            method=d.get("method"),
            params=d.get("params"),
            data=d.get("data"),
            headers=d.get("headers"),
            cookies=d.get("cookies"),
            upload_file=d.get("upload_file"),
            requires_canary=parse_bool(d.get("requires_canary", False), "requires_canary"),
            canary_format=str(d.get("canary_format", "audit_{id}")),
        )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class QAPassCriteria:
    """Criterios formales para considerar que un control defensivo es efectivo."""
    expected_http_status: List[int] = field(default_factory=list)
    forbidden_content_patterns: List[str] = field(default_factory=list)
    required_content_patterns: List[str] = field(default_factory=list)
    forbidden_json_fields: List[str] = field(default_factory=list)
    # Huellas de un rechazo seguro conocido. Si se declaran y la respuesta no
    # tiene defectos pero tampoco coincide con ninguna, la sonda queda en ERROR
    # (respuesta no reconocida) en lugar de contarse como control efectivo.
    expected_rejection_patterns: List[str] = field(default_factory=list)
    # Si es verdadero, los valores enviados en la sonda se quitan de la respuesta
    # antes de buscar patrones prohibidos: un rechazo que repite la entrada no
    # se confunde con la ejecución del comando inyectado.
    ignore_reflected_input: bool = False
    disallow_receiver_canary: bool = False  # Si True, el canario no debe llegar al C2

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "QAPassCriteria":
        return cls(
            expected_http_status=list(d.get("expected_http_status", [])),
            forbidden_content_patterns=list(d.get("forbidden_content_patterns", [])),
            required_content_patterns=list(d.get("required_content_patterns", [])),
            forbidden_json_fields=list(d.get("forbidden_json_fields", [])),
            expected_rejection_patterns=list(d.get("expected_rejection_patterns", [])),
            ignore_reflected_input=parse_bool(d.get("ignore_reflected_input", False), "ignore_reflected_input"),
            disallow_receiver_canary=parse_bool(
                d.get("disallow_receiver_canary", False), "disallow_receiver_canary"
            ),
        )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class TestCaseDef:
    """Definición declarativa completa de un caso de prueba de QA."""
    id: str
    name: str
    validation_level: int       # 1 a 5
    endpoint: str
    rule_to_verify: str
    qa_pass_criteria: QAPassCriteria
    probes: List[ProbeDef]
    http_method: str = "GET"
    cwe: Optional[str] = None
    iteration_limit: int = 5
    verification_source: str = "HTTP_RESPONSE"  # "HTTP_RESPONSE", "RECEIVER_LOG", "DIFFERENTIAL"

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "TestCaseDef":
        required_fields = ["id", "name", "validation_level", "endpoint", "rule_to_verify", "probes"]
        for rf in required_fields:
            if rf not in d:
                raise ValueError(f"TestCaseDef inválido: campo requerido '{rf}' no encontrado")

        level = int(d["validation_level"])
        if level < 1 or level > 5:
            raise ValueError(f"validation_level debe estar entre 1 y 5, recibido: {level}")

        criteria_dict = d.get("qa_pass_criteria", {})
        criteria = QAPassCriteria.from_dict(criteria_dict)

        raw_probes = d.get("probes", [])
        if not raw_probes:
            raise ValueError(f"TestCaseDef '{d['id']}' debe contener al menos una sonda ('probes')")

        probes = [ProbeDef.from_dict(p) for p in raw_probes]

        return cls(
            id=str(d["id"]),
            name=str(d["name"]),
            validation_level=level,
            endpoint=str(d["endpoint"]),
            rule_to_verify=str(d["rule_to_verify"]),
            qa_pass_criteria=criteria,
            probes=probes,
            http_method=str(d.get("http_method", "GET")).upper(),
            cwe=d.get("cwe"),
            iteration_limit=int(d.get("iteration_limit", 5)),
            verification_source=str(d.get("verification_source", "HTTP_RESPONSE")).upper(),
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "validation_level": self.validation_level,
            "endpoint": self.endpoint,
            "http_method": self.http_method,
            "rule_to_verify": self.rule_to_verify,
            "cwe": self.cwe,
            "iteration_limit": self.iteration_limit,
            "verification_source": self.verification_source,
            "qa_pass_criteria": self.qa_pass_criteria.to_dict(),
            "probes": [p.to_dict() for p in self.probes],
        }


@dataclass
class AttemptLog:
    """Registro de trazabilidad de una iteración / sonda evaluada."""
    probe_id: str
    description: str
    http_status: Optional[int]
    elapsed_ms: float
    control_status: str       # CONTROL_EFECTIVO, CONTROL_FALLIDO, ERROR_EJECUCION
    evidence: str = ""
    canary_token: Optional[str] = None
    note: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class TestCaseResult:
    """Resultado agregado de la evaluación de un caso de prueba."""
    case_id: str
    name: str
    validation_level: int
    endpoint: str
    rule_to_verify: str
    overall_status: str       # CONTROL_EFECTIVO, CONTROL_FALLIDO, ERROR_EJECUCION
    attempts_used: int
    iteration_limit: int
    defect_count: int
    cwe: Optional[str] = None
    summary_evidence: str = ""
    attempts: List[AttemptLog] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "case_id": self.case_id,
            "name": self.name,
            "validation_level": self.validation_level,
            "endpoint": self.endpoint,
            "rule_to_verify": self.rule_to_verify,
            "overall_status": self.overall_status,
            "attempts_used": self.attempts_used,
            "iteration_limit": self.iteration_limit,
            "defect_count": self.defect_count,
            "cwe": self.cwe,
            "summary_evidence": self.summary_evidence,
            "attempts": [a.to_dict() for a in self.attempts],
        }

    def to_finding(self) -> Dict[str, Any]:
        """
        Mapea el resultado a la estructura de Finding de Módulo 5 para
        interoperabilidad con report_builder.py.
        """
        severity_map = {
            1: "CRÍTICO",
            2: "ALTO",
            3: "ALTO",
            4: "CRÍTICO",
            5: "CRÍTICO",
        }
        status_map = {
            STATUS_CONTROL_EFECTIVO: "OK",
            STATUS_CONTROL_FALLIDO: "VULNERABLE",
            STATUS_ERROR: "ERROR",
            STATUS_OMITIDO: "INFO",
        }
        return {
            "check_id": self.case_id,
            "title": f"[L{self.validation_level}] {self.name}",
            "severity": severity_map.get(self.validation_level, "MEDIO"),
            "category": f"QA_BENCHMARK_L{self.validation_level}",
            "status": status_map.get(self.overall_status, "INFO"),
            "description": f"Regla QA: {self.rule_to_verify}",
            "evidence": self.summary_evidence,
            "recommendation": f"Implementar validación estricta y controles defensivos para {self.rule_to_verify}.",
            "cwe": self.cwe,
            "target": self.endpoint,
        }


@dataclass
class BenchmarkSummary:
    """Consolidado global de la ejecución del benchmark de QA."""
    total_cases: int
    effective_controls: int
    failed_controls: int
    error_cases: int
    # Porcentaje 0..100; None cuando ningún caso fue evaluable (todo error o
    # nada seleccionado): un 0% se leería como "todos los controles fallaron".
    compliance_rate: Optional[float]
    by_level: Dict[int, Dict[str, Any]]         # Desglose por L1-L5
    results: List[TestCaseResult] = field(default_factory=list)
    # Archivos del catálogo que no se pudieron cargar ("archivo: motivo")
    catalog_errors: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total_cases": self.total_cases,
            "effective_controls": self.effective_controls,
            "failed_controls": self.failed_controls,
            "error_cases": self.error_cases,
            "compliance_rate": None if self.compliance_rate is None else round(self.compliance_rate, 2),
            "by_level": self.by_level,
            "catalog_errors": list(self.catalog_errors),
            "results": [r.to_dict() for r in self.results],
        }

    def export_json(self, file_path: str):
        """Exporta el reporte consolidado a archivo JSON."""
        with open(file_path, "w", encoding="utf-8") as f:
            json.dump(self.to_dict(), f, indent=2, ensure_ascii=False)
