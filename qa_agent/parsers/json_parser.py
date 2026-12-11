"""
================================================================================
 MÓDULO 3B: PARSER DE RESPUESTAS JSON Y VALIDACIÓN DE ESQUEMAS
================================================================================
 Analizador para respuestas de APIs REST:
 - Parseo seguro con control de excepciones y reporte detallado de errores sintácticos
 - Navegación segura por rutas anidadas mediante dot-notation (ej: "data.users.0.email")
 - Validador ligero de contratos de esquema (campos obligatorios, tipos y valores nulos)
 - Detección de anomalías en respuestas de API (ej: Content-Type JSON pero cuerpo HTML)
================================================================================
"""

import json
from typing import Any, Dict, List, Optional, Tuple, Type, Union


class JSONResponseParser:
    """
    Parser y validador de respuestas estructuradas JSON para auditoría de APIs.
    """

    def __init__(self, raw_text: str, content_type_header: str = ""):
        self.raw_text = raw_text or ""
        self.content_type_header = content_type_header.lower()
        self.is_valid_json = False
        self.parse_error: Optional[str] = None
        self.data: Any = None

        self._parse()

    def _parse(self):
        stripped = self.raw_text.strip()
        if not stripped:
            self.parse_error = "Cuerpo de respuesta vacío"
            return

        try:
            self.data = json.loads(stripped)
            self.is_valid_json = True
        except json.JSONDecodeError as e:
            self.parse_error = f"Error de sintaxis JSON en línea {e.lineno}, col {e.colno}: {e.msg}"

    def is_html_error_page(self) -> bool:
        """
        Detecta si la respuesta devuelta es en realidad una página de error HTML
        a pesar de que el cliente solicitó JSON o el endpoint es una API REST.
        """
        trimmed = self.raw_text.strip().lower()
        return trimmed.startswith("<!doctype html") or trimmed.startswith("<html") or "<head>" in trimmed

    def query(self, path: str, default: Any = None) -> Any:
        """
        Recorre la estructura JSON usando notación de puntos e índices:
        Ejemplo: parser.query("users.0.username", default="anónimo")
        """
        if not self.is_valid_json or self.data is None:
            return default

        tokens = path.split(".")
        current = self.data

        for token in tokens:
            if isinstance(current, dict):
                if token in current:
                    current = current[token]
                else:
                    return default
            elif isinstance(current, list):
                if token.isdigit():
                    idx = int(token)
                    if 0 <= idx < len(current):
                        current = current[idx]
                    else:
                        return default
                else:
                    return default
            else:
                return default

        return current

    def validate_schema(
        self,
        expected_schema: Dict[str, Union[Type, Tuple[Type, ...]]],
        target_dict: Optional[Dict[str, Any]] = None,
        allow_null: bool = False
    ) -> Tuple[bool, List[str]]:
        """
        Valida que un objeto JSON contenga los campos requeridos con sus tipos esperados.

        Ejemplo:
            schema = {
                "id": int,
                "username": str,
                "email": str,
                "is_active": bool
            }
            valid, errors = parser.validate_schema(schema)
        """
        errors = []
        obj = target_dict if target_dict is not None else self.data

        if not isinstance(obj, dict):
            return False, [f"El objeto raíz debe ser un diccionario, se recibió {type(obj).__name__}"]

        for field_name, expected_type in expected_schema.items():
            if field_name not in obj:
                errors.append(f"Campo obligatorio ausente: '{field_name}'")
                continue

            value = obj[field_name]
            if value is None:
                if not allow_null:
                    errors.append(f"El campo '{field_name}' es nulo y allow_null=False")
                continue

            # Verificación de tipo
            if not isinstance(value, expected_type):
                expected_name = (
                    expected_type.__name__
                    if hasattr(expected_type, "__name__")
                    else str(expected_type)
                )
                actual_name = type(value).__name__
                errors.append(
                    f"Tipo inválido en '{field_name}': esperado {expected_name}, recibido {actual_name}"
                )

        return (len(errors) == 0), errors

    def count_items(self, path: Optional[str] = None) -> int:
        """Retorna la cantidad de elementos en una lista dentro del JSON."""
        target = self.query(path) if path else self.data
        if isinstance(target, (list, dict)):
            return len(target)
        return 0

    def summary(self) -> Dict[str, Any]:
        """Resumen del análisis JSON."""
        return {
            "is_valid_json": self.is_valid_json,
            "root_type": type(self.data).__name__ if self.is_valid_json else "None",
            "parse_error": self.parse_error,
            "is_html_error_page": self.is_html_error_page(),
            "items_count": self.count_items(),
        }
