"""
Módulo Core: Cliente HTTP resiliente y utilidades de codificación/formato.
"""

from .http_client import SecurityQAClient, ResponseAudit, ResponseCategory
from .encoders import InputEncoder, JSONFuzzer

__all__ = [
    "SecurityQAClient",
    "ResponseAudit",
    "ResponseCategory",
    "InputEncoder",
    "JSONFuzzer",
]
