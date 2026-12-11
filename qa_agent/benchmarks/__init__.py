"""
================================================================================
 MÓDULO 6: BANCO DE ESCENARIOS DE QA Y EVALUACIÓN DE CONTROLES (L1-L5)
================================================================================
 Provee:
   - Esquema formal y modelos de datos para casos de prueba declarativos (L1-L5).
   - Motor de evaluación (BenchmarkRunner) con validación estricta de filtros.
   - Verificación de telemetría diferencial en receiver.py con tokens canarios.
   - Reportes de conformidad de controles (CONTROL_EFECTIVO vs CONTROL_FALLIDO).
   - Mapeo opcional hacia Finding de Módulo 5 para interoperabilidad de reportes.
================================================================================
"""

from .schema import (
    ProbeDef,
    QAPassCriteria,
    TestCaseDef,
    AttemptLog,
    TestCaseResult,
    BenchmarkSummary,
)
from .evaluator import BenchmarkRunner

__all__ = [
    "ProbeDef",
    "QAPassCriteria",
    "TestCaseDef",
    "AttemptLog",
    "TestCaseResult",
    "BenchmarkSummary",
    "BenchmarkRunner",
]
