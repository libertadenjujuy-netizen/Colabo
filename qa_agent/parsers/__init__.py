"""
================================================================================
 MÓDULO 3: PARSERS DE RESPUESTA Y DETECCIÓN DE ANOMALÍAS
================================================================================
 Exporta parsers estructurados para HTML, JSON y detección de fugas de información.
"""

from .html_parser import HTMLResponseParser, HTMLForm, FormElement
from .json_parser import JSONResponseParser
from .leak_detector import LeakDetector, LeakFinding

__all__ = [
    "HTMLResponseParser",
    "HTMLForm",
    "FormElement",
    "JSONResponseParser",
    "LeakDetector",
    "LeakFinding",
]
