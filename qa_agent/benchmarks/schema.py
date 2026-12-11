"""
================================================================================
 ESQUEMAS Y MODELOS DEL BANCO DE QA (MÓDULO 6)
================================================================================
 Define las estructuras de datos declarativas usadas por el BenchmarkRunner:
 - ProbeDef        : definición de una sonda individual
 - QAPassCriteria  : criterios para considerar un control como efectivo
 - TestCaseDef     : caso de prueba completo (endpoint + regla + sondas)
 - AttemptLog      : registro de cada intento de ejecución de una sonda
 - TestCaseResult  : resultado consolidado de un caso (mapeable a Finding M5)
 - BenchmarkSummary: métricas agregadas y tasa de conformidad
================================================================================
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional

# --------------------------------------------------------------------------- #
# Constantes de estado
# --------------------------------------------------------------------------- #
STATUS_CONTROL_EFECTIVO = "CONTROL_EFECTIVO"
STATUS_CONTROL_FALLIDO = "CONTROL_FALLIDO"
STATUS_ERROR = "ERROR"

VALID_STATUSES = (STATUS_CONTROL_EFECTIVO, STATUS_CONTROL_FALLIDO, STATUS_ERROR)

# Niveles de validación soportados (1 = más crítico, 5 = más avanzado)
VALID_LEVELS = (1, 2, 3, 4, 5)

# Severidad por nivel de validación (usada al mapear a Finding de Módulo 5)
LEVEL_SEVERITY = {
    1: "CRÍTICO",
    2: "ALTO",
    3: "MEDIO",
    4: "ALTO",
    5: "MEDIO",
}


# --------------------------------------------------------------------------- #
# ProbeDef
# --------------------------------------------------------------------------- #
@dataclass
class ProbeDef:
    """Definición declarativa de una sonda individual."""

    probe_id: str
    description: str = ""
    method: str = "GET"
    params: Dict[str, Any] = field(default_factory=dict)
    headers: Dict[str, Any] = field(default_factory=dict)
    body: Any = None
    requires_canary: bool = False
    canary_format: str = "audit_{id}"

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ProbeDef":
        if not data or not data.get("probe_id"):
            raise ValueError("ProbeDef requiere un 'probe_id' no vacío")
        return cls(
            probe_id=data["probe_id"],
            description=data.get("description", ""),
            method=data.get("method", "GET"),
            params=data.get("params", {}) or {},
            headers=data.get("headers", {}) or {},
            body=data.get("body"),
            requires_canary=bool(data.get("requires_canary", False)),
            canary_format=data.get("canary_format", "audit_{id}"),
        )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# --------------------------------------------------------------------------- #
# QAPassCriteria
# --------------------------------------------------------------------------- #
@dataclass
class QAPassCriteria:
    """Criterios que definen cuándo un control se considera efectivo."""

    expected_http_status: List[int] = field(default_factory=list)
    forbidden_content_patterns: List[str] = field(default_factory=list)
    required_content_patterns: List[str] = field(default_factory=list)
    forbidden_canary_callback: bool = True

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> "QAPassCriteria":
        data = data or {}
        return cls(
            expected_http_status=list(data.get("expected_http_status", []) or []),
            forbidden_content_patterns=list(
                data.get("forbidden_content_patterns", []) or []
            ),
            required_content_patterns=list(
                data.get("required_content_patterns", []) or []
            ),
            forbidden_canary_callback=bool(
                data.get("forbidden_canary_callback", True)
            ),
        )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def find_forbidden(self, payload: Any) -> List[str]:
        """Busca patrones prohibidos de forma RECURSIVA en la respuesta.

        Acepta tanto texto plano como estructuras JSON ya parseadas (dict/list)
        y recorre todos los niveles anidados. Evita el falso negativo de revisar
        sólo las claves de primer nivel: datos sensibles como 'password' dentro
        de un objeto anidado (p.ej. {"user": {"extra": {"password": "..."}}})
        también se detectan. Devuelve la lista de patrones encontrados.
        """
        if not self.forbidden_content_patterns:
            return []

        found: List[str] = []

        def _scan(node: Any) -> None:
            if isinstance(node, dict):
                for k, v in node.items():
                    _scan(k)
                    _scan(v)
            elif isinstance(node, (list, tuple)):
                for item in node:
                    _scan(item)
            else:
                text = node if isinstance(node, str) else str(node)
                lowered = text.lower()
                for pat in self.forbidden_content_patterns:
                    if pat.lower() in lowered and pat not in found:
                        found.append(pat)

        _scan(payload)
        return found


# --------------------------------------------------------------------------- #
# TestCaseDef
# --------------------------------------------------------------------------- #
@dataclass
class TestCaseDef:
    """Caso de prueba declarativo completo."""

    id: str
    name: str
    validation_level: int
    endpoint: str
    rule_to_verify: str
    qa_pass_criteria: QAPassCriteria = field(default_factory=QAPassCriteria)
    probes: List[ProbeDef] = field(default_factory=list)
    cwe: Optional[str] = None
    iteration_limit: int = 3

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "TestCaseDef":
        if not data or not data.get("id"):
            raise ValueError("TestCaseDef requiere un 'id' no vacío")

        level = data.get("validation_level")
        if level not in VALID_LEVELS:
            raise ValueError(
                f"validation_level inválido: {level!r} (válidos: {VALID_LEVELS})"
            )

        probes_raw = data.get("probes", []) or []
        probes = [ProbeDef.from_dict(p) for p in probes_raw]

        return cls(
            id=data["id"],
            name=data.get("name", data["id"]),
            validation_level=level,
            endpoint=data.get("endpoint", ""),
            rule_to_verify=data.get("rule_to_verify", ""),
            qa_pass_criteria=QAPassCriteria.from_dict(data.get("qa_pass_criteria")),
            probes=probes,
            cwe=data.get("cwe"),
            iteration_limit=int(data.get("iteration_limit", 3)),
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "validation_level": self.validation_level,
            "endpoint": self.endpoint,
            "rule_to_verify": self.rule_to_verify,
            "qa_pass_criteria": self.qa_pass_criteria.to_dict(),
            "probes": [p.to_dict() for p in self.probes],
            "cwe": self.cwe,
            "iteration_limit": self.iteration_limit,
        }


# --------------------------------------------------------------------------- #
# AttemptLog
# --------------------------------------------------------------------------- #
@dataclass
class AttemptLog:
    """Registro de un único intento de ejecución de una sonda."""

    attempt_number: int
    probe_id: str
    request_summary: str = ""
    http_status: Optional[int] = None
    response_snippet: str = ""
    canary_token: Optional[str] = None
    canary_callback_received: bool = False
    defect_detected: bool = False
    notes: str = ""

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AttemptLog":
        return cls(
            attempt_number=int(data.get("attempt_number", 0)),
            probe_id=data.get("probe_id", ""),
            request_summary=data.get("request_summary", ""),
            http_status=data.get("http_status"),
            response_snippet=data.get("response_snippet", ""),
            canary_token=data.get("canary_token"),
            canary_callback_received=bool(data.get("canary_callback_received", False)),
            defect_detected=bool(data.get("defect_detected", False)),
            notes=data.get("notes", ""),
        )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# --------------------------------------------------------------------------- #
# TestCaseResult
# --------------------------------------------------------------------------- #
@dataclass
class TestCaseResult:
    """Resultado consolidado de un caso de prueba."""

    case_id: str
    name: str
    validation_level: int
    endpoint: str
    rule_to_verify: str
    overall_status: str
    attempts_used: int = 0
    iteration_limit: int = 3
    defect_count: int = 0
    cwe: Optional[str] = None
    summary_evidence: str = ""
    attempts: List[AttemptLog] = field(default_factory=list)

    def to_finding(self) -> Dict[str, Any]:
        """Mapea el resultado al formato Finding del Módulo 5."""
        if self.overall_status == STATUS_CONTROL_FALLIDO:
            status = "VULNERABLE"
            severity = LEVEL_SEVERITY.get(self.validation_level, "MEDIO")
        elif self.overall_status == STATUS_CONTROL_EFECTIVO:
            status = "OK"
            severity = "INFORMATIVO"
        else:
            status = "ERROR"
            severity = "DESCONOCIDO"

        return {
            "check_id": self.case_id,
            "name": self.name,
            "status": status,
            "severity": severity,
            "validation_level": self.validation_level,
            "endpoint": self.endpoint,
            "rule_to_verify": self.rule_to_verify,
            "cwe": self.cwe,
            "defect_count": self.defect_count,
            "attempts_used": self.attempts_used,
            "iteration_limit": self.iteration_limit,
            "evidence": self.summary_evidence,
        }

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["attempts"] = [a.to_dict() for a in self.attempts]
        return d


# --------------------------------------------------------------------------- #
# BenchmarkSummary
# --------------------------------------------------------------------------- #
@dataclass
class BenchmarkSummary:
    """Métricas agregadas de una corrida del banco de QA."""

    total_cases: int
    effective_controls: int
    failed_controls: int
    error_cases: int
    compliance_rate: float
    by_level: Dict[int, Dict[str, Any]] = field(default_factory=dict)
    results: List[TestCaseResult] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total_cases": self.total_cases,
            "effective_controls": self.effective_controls,
            "failed_controls": self.failed_controls,
            "error_cases": self.error_cases,
            "compliance_rate": self.compliance_rate,
            "by_level": {str(k): v for k, v in self.by_level.items()},
            "results": [r.to_dict() for r in self.results],
            "findings": [r.to_finding() for r in self.results],
        }

    def export_json(self, path: str) -> str:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(self.to_dict(), f, ensure_ascii=False, indent=2)
        return path
