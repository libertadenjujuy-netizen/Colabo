"""
================================================================================
 MÓDULO 5: ORQUESTADOR DE AUDITORÍA Y REPORTE CONSOLIDADO
================================================================================
 Exporta el orquestador de alto nivel, los escenarios y el constructor de reportes.
"""

from .scenarios import (
    Finding,
    ScenarioResult,
    HttpSecurityScenarios,
    EnvironmentScenarios,
    SEVERITY_RANK,
)
from .report_builder import AuditReport
from .auditor import SecurityAuditor

__all__ = [
    "Finding",
    "ScenarioResult",
    "HttpSecurityScenarios",
    "EnvironmentScenarios",
    "SEVERITY_RANK",
    "AuditReport",
    "SecurityAuditor",
]
