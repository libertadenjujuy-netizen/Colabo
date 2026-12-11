"""
================================================================================
 MÓDULO 2: UTILIDADES DE CODIFICACIÓN Y FORMATEO DE PARÁMETROS
================================================================================
 Herramientas para pruebas de validación de entradas y robustez de parsers:
 - Codificación URL (estándar, doble, total y variantes unicode/IIS)
 - Codificación Base64 (estándar, url-safe, con/sin padding)
 - Transformación a entidades HTML y representaciones hexadecimales
 - Fuzzer y generador de variantes JSON (type-juggling, anidamiento profundo,
   cargas malformadas y pruebas de límites)
================================================================================
"""

import base64
import html
import json
import urllib.parse
from typing import Any, Dict, List, Union


class InputEncoder:
    """Utilidades de transformación y codificación de datos para pruebas de QA."""

    @staticmethod
    def url_encode(text: str, plus: bool = False, safe: str = "") -> str:
        """Codificación URL estándar (RFC 3986)."""
        if plus:
            return urllib.parse.quote_plus(text, safe=safe)
        return urllib.parse.quote(text, safe=safe)

    @staticmethod
    def double_url_encode(text: str) -> str:
        """
        Doble codificación URL (% -> %25).
        Permite evaluar si una capa intermedia (proxy inverso, WAF) normaliza una vez
        y la aplicación backend normaliza una segunda vez.
        """
        first_pass = urllib.parse.quote(text, safe="")
        return urllib.parse.quote(first_pass, safe="")

    @staticmethod
    def all_chars_url_encode(text: str) -> str:
        """Codifica todos los caracteres a formato %XX, incluidos alfanuméricos."""
        return "".join(f"%{ord(c):02X}" for c in text)

    @staticmethod
    def unicode_iis_encode(text: str) -> str:
        """
        Codificación estilo Unicode para servidores ASP.NET/IIS (%u00XX).
        Útil para probar el comportamiento de parsers heredados.
        """
        return "".join(f"%u00{ord(c):02X}" if ord(c) < 256 else f"%u{ord(c):04X}" for c in text)

    @staticmethod
    def b64_encode(data: Union[str, bytes], url_safe: bool = False, strip_padding: bool = False) -> str:
        """
        Codificación en Base64 con soporte para variantes URL-safe y control de padding.
        """
        raw_bytes = data.encode("utf-8") if isinstance(data, str) else data
        if url_safe:
            encoded = base64.urlsafe_b64encode(raw_bytes).decode("ascii")
        else:
            encoded = base64.b64encode(raw_bytes).decode("ascii")

        if strip_padding:
            encoded = encoded.rstrip("=")
        return encoded

    @staticmethod
    def b64_decode(encoded_str: str) -> bytes:
        """Decodifica Base64 agregando automáticamente el padding '=' faltante si aplica."""
        missing_padding = len(encoded_str) % 4
        if missing_padding:
            encoded_str += "=" * (4 - missing_padding)
        # Soportar tanto urlsafe como estándar
        normalized = encoded_str.replace("-", "+").replace("_", "/")
        return base64.b64decode(normalized)

    @staticmethod
    def html_entity_encode(text: str, hex_format: bool = False) -> str:
        """
        Convierte caracteres a entidades HTML (nominales o numéricas &#x...; / &#...;).
        """
        if hex_format:
            return "".join(f"&#x{ord(c):X};" for c in text)
        return "".join(f"&#{ord(c)};" for c in text)

    @staticmethod
    def hex_encode(text: str, prefix: str = "\\x") -> str:
        """Representación hexadecimal con prefijo configurable (ej. \\x41 o %41 o 0x41)."""
        return "".join(f"{prefix}{ord(c):02x}" for c in text)


class JSONFuzzer:
    """Generador de variantes JSON para pruebas de robustez de deserializadores y validadores."""

    @staticmethod
    def generate_type_juggling_cases(key: str, base_value: Any) -> List[Dict[str, Any]]:
        """
        Genera variaciones de tipo para un parámetro específico.
        Permite evaluar cómo reacciona el validador a entradas fuertemente tipadas:
        - Cadena de texto
        - Número entero
        - Número decimal
        - Booleano
        - Array
        - Objeto anidado
        - Null
        """
        cases = [
            {key: str(base_value)},
            {key: 12345},
            {key: 123.45},
            {key: True},
            {key: False},
            {key: None},
            {key: [base_value]},
            {key: []},
            {key: {"inner": base_value}},
            {key: {}},
        ]
        return cases

    @staticmethod
    def generate_malformed_json(base_dict: Dict[str, Any], anomaly_type: str = "trailing_comma") -> str:
        """
        Genera intencionalmente cadenas JSON sintácticamente incorrectas
        para verificar que el servidor responda con 400 Bad Request controlado
        y no con excepciones no controladas 500 Internal Server Error.
        """
        valid_json = json.dumps(base_dict, indent=2)

        if anomaly_type == "trailing_comma":
            # Agregar coma sobrante antes de cerrar llave
            return valid_json.rstrip("}\n ") + ",\n}"
        elif anomaly_type == "unquoted_keys":
            # Llaves sin comillas: {key: "value"}
            return re.sub(r'"(\w+)":', r"\1:", valid_json)
        elif anomaly_type == "single_quotes":
            # Reemplazar comillas dobles por comillas simples
            return valid_json.replace('"', "'")
        elif anomaly_type == "truncated":
            # Cortar a la mitad
            return valid_json[: len(valid_json) // 2]
        elif anomaly_type == "control_chars":
            # Inyectar bytes de control nulos o saltos de línea sin escapar
            return valid_json.replace('"', '"\x00', 1)
        else:
            return valid_json + "MALFORMED"

    @staticmethod
    def generate_deeply_nested_json(depth: int = 40, key: str = "data") -> str:
        """
        Genera una estructura de objetos anidados a gran profundidad.
        Verifica si el parser JSON impone límites de profundidad de recursión
        para prevenir consumo excesivo de memoria en el servidor.
        """
        nested = "test_value"
        for _ in range(depth):
            nested = {key: nested}
        return json.dumps(nested)

    @staticmethod
    def generate_large_payload(key: str = "content", size_kb: int = 100) -> Dict[str, str]:
        """
        Genera un payload de tamaño controlado en kilobytes para probar
        los límites máximos de solicitud (MaxRequestBodySize / RequestLimits).
        """
        chunk = "A" * 1024  # 1 KB
        return {key: chunk * size_kb}
