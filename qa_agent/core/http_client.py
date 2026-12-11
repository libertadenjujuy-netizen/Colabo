"""
================================================================================
 MÓDULO 1: CLIENTE HTTP DE QA Y AUDITORÍA DE SEGURIDAD
================================================================================
 Provee una sesión HTTP orientada a testing con:
 - Persistencia y auditoría de cookies (flags HttpOnly, Secure, SameSite)
 - Gestión y auto-inyección de tokens anti-CSRF (ASP.NET, Django, Rails, etc.)
 - Clasificación exhaustiva de respuestas y análisis de redirecciones (302, 401, 403)
 - Inspección de cabeceras de seguridad requeridas (HSTS, CSP, X-Frame-Options, etc.)
================================================================================
"""

import re
import time
from enum import Enum
from typing import Dict, Any, Optional, List, Tuple
from urllib.parse import urlparse, urljoin
import requests


class ResponseCategory(Enum):
    SUCCESS = "SUCCESS"                        # 200, 201, 204
    REDIRECT_AUTH = "REDIRECT_AUTH"            # 302 hacia /login o página de autenticación
    REDIRECT_DASHBOARD = "REDIRECT_DASHBOARD"  # 302 hacia /dashboard, /admin, /home
    REDIRECT_OTHER = "REDIRECT_OTHER"          # 301, 302, 307 genérico
    ACCESS_DENIED = "ACCESS_DENIED"            # 401 Unauthorized o 403 Forbidden
    CLIENT_ERROR = "CLIENT_ERROR"              # 400, 404, 405, 422
    SERVER_ERROR = "SERVER_ERROR"              # 500, 502, 503, 504
    UNKNOWN = "UNKNOWN"


# Cabeceras de seguridad recomendadas por OWASP Secure Headers Project
RECOMMENDED_SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Content-Security-Policy",
    "Referrer-Policy",
]

# Nombres comunes de campos anti-CSRF en diferentes frameworks
CSRF_FIELD_CANDIDATES = [
    "__RequestVerificationToken",   # ASP.NET MVC / Razor Pages / WebForms
    "csrf_token",                   # Flask-WTF / Genérico
    "csrfmiddlewaretoken",          # Django
    "_csrf",                        # Express.js / Spring Security
    "authenticity_token",           # Ruby on Rails
    "_token",                       # Laravel
    "csrf-token"                    # Meta tags
]


class ResponseAudit:
    """Contenedor de auditoría para la respuesta de una petición HTTP."""

    def __init__(self, raw_response: requests.Response, elapsed_ms: float):
        self.raw_response = raw_response
        self.status_code = raw_response.status_code
        self.url = raw_response.url
        self.elapsed_ms = elapsed_ms
        self.headers = dict(raw_response.headers)
        self.text = raw_response.text
        self.content_length = len(raw_response.content)

        # Análisis de redirecciones
        self.redirect_chain: List[Tuple[int, str]] = [
            (hop.status_code, hop.url) for hop in raw_response.history
        ]
        self.location = raw_response.headers.get("Location")

        # Clasificación del estado
        self.category = self._classify_category()

        # Auditoría de cabeceras de seguridad
        self.security_headers_present: Dict[str, str] = {}
        self.missing_security_headers: List[str] = []
        self._audit_security_headers()

        # Auditoría de cookies recibidas
        self.cookies = raw_response.cookies.get_dict()
        self.cookies_audit = self._audit_cookies()

    def _classify_category(self) -> ResponseCategory:
        code = self.status_code

        # Evaluar historial de redirecciones si la petición final es 200 pero vino de un 302
        first_hop_status = self.redirect_chain[0][0] if self.redirect_chain else None
        target_path = urlparse(self.url).path.lower()

        if code in [401, 403]:
            return ResponseCategory.ACCESS_DENIED

        if code in [301, 302, 303, 307, 308] or (self.redirect_chain and code == 200):
            # Analizar la URL de destino o el header Location
            dest = (self.location or target_path).lower()
            if any(k in dest for k in ["login", "signin", "auth", "unauthorized", "accessdenied"]):
                return ResponseCategory.REDIRECT_AUTH
            if any(k in dest for k in ["admin", "dashboard", "panel", "home", "portal", "profile"]):
                return ResponseCategory.REDIRECT_DASHBOARD
            return ResponseCategory.REDIRECT_OTHER

        if 200 <= code < 300:
            return ResponseCategory.SUCCESS

        if 400 <= code < 500:
            return ResponseCategory.CLIENT_ERROR

        if 500 <= code < 600:
            return ResponseCategory.SERVER_ERROR

        return ResponseCategory.UNKNOWN

    def _audit_security_headers(self):
        for header in RECOMMENDED_SECURITY_HEADERS:
            matched_key = next((k for k in self.headers if k.lower() == header.lower()), None)
            if matched_key:
                self.security_headers_present[header] = self.headers[matched_key]
            else:
                self.missing_security_headers.append(header)

    def _audit_cookies(self) -> List[Dict[str, Any]]:
        cookie_records = []
        for cookie in self.raw_response.cookies:
            # Inspeccionar atributos de seguridad
            cookie_records.append({
                "name": cookie.name,
                "value_length": len(cookie.value),
                "domain": cookie.domain,
                "path": cookie.path,
                "secure": bool(cookie.secure),
                "httponly": bool(cookie.has_nonstandard_attr("httponly") or "httponly" in cookie._rest),
                "samesite": cookie.get_nonstandard_attr("samesite") or "NotSpecified",
            })
        return cookie_records

    def json_safe(self) -> Optional[Any]:
        """Intenta parsear el cuerpo como JSON de manera segura."""
        try:
            return self.raw_response.json()
        except Exception:
            return None

    def summary(self) -> Dict[str, Any]:
        """Resumen estructurado para reportes de QA."""
        return {
            "status_code": self.status_code,
            "category": self.category.value,
            "url": self.url,
            "elapsed_ms": round(self.elapsed_ms, 2),
            "redirects_count": len(self.redirect_chain),
            "redirect_chain": self.redirect_chain,
            "missing_security_headers": self.missing_security_headers,
            "cookies_count": len(self.cookies),
        }


class SecurityQAClient:
    """
    Cliente HTTP resiliente diseñado para diagnóstico de seguridad de aplicaciones web.
    Permite emular flujos de usuario, verificar controles de acceso y validar políticas.
    """

    def __init__(
        self,
        base_url: Optional[str] = None,
        default_timeout: float = 10.0,
        verify_ssl: bool = True,
        user_agent: Optional[str] = None,
    ):
        self.base_url = base_url.rstrip("/") if base_url else ""
        self.default_timeout = default_timeout
        self.verify_ssl = verify_ssl

        self.session = requests.Session()
        self.session.verify = verify_ssl

        # User-Agent descriptivo para QA y diagnóstico
        self.user_agent = user_agent or "SecurityQAAgent/1.0 (App Diagnostic & Verification Tool)"
        self.session.headers.update({
            "User-Agent": self.user_agent,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,application/json,*/*;q=0.8",
            "Accept-Language": "es-ES,es;q=0.9,en;q=0.8",
        })

        # Almacén de tokens CSRF capturados
        self.active_csrf_tokens: Dict[str, str] = {}

    def _resolve_url(self, path_or_url: str) -> str:
        if path_or_url.startswith(("http://", "https://")):
            return path_or_url
        if self.base_url:
            return urljoin(self.base_url + "/", path_or_url.lstrip("/"))
        return path_or_url

    def set_header(self, key: str, value: str):
        """Define o actualiza una cabecera global en la sesión."""
        self.session.headers[key] = value

    def set_auth_bearer(self, token: str):
        """Configura autenticación de tipo Bearer token."""
        self.set_header("Authorization", f"Bearer {token}")

    def clear_auth(self):
        """Elimina cabeceras de autenticación de la sesión."""
        self.session.headers.pop("Authorization", None)

    def clear_cookies(self):
        """Reinicia el almacén de cookies para simular una sesión limpia."""
        self.session.cookies.clear()
        self.active_csrf_tokens.clear()

    def get_cookie(self, name: str) -> Optional[str]:
        """Obtiene el valor de una cookie almacenada en la sesión actual."""
        return self.session.cookies.get(name)

    def extract_csrf_tokens(self, html_content: str) -> Dict[str, str]:
        """
        Analiza el contenido HTML y extrae tokens anti-CSRF desde formularios (<input>)
        o desde etiquetas <meta>.
        """
        extracted = {}

        # 1. Búsqueda en inputs ocultos: <input type="hidden" name="..." value="..." />
        input_pattern = re.compile(
            r'<input[^>]+name=[\'"]([^\'"]+)[\'"][^>]+value=[\'"]([^\'"]*)[\'"]|<input[^>]+value=[\'"]([^\'"]*)[\'"][^>]+name=[\'"]([^\'"]+)[\'"]',
            re.IGNORECASE
        )
        for match in input_pattern.finditer(html_content):
            name = match.group(1) or match.group(4)
            val = match.group(2) or match.group(3)
            if name and any(candidate.lower() == name.lower() for candidate in CSRF_FIELD_CANDIDATES):
                extracted[name] = val
                self.active_csrf_tokens[name] = val

        # 2. Búsqueda en etiquetas <meta name="csrf-token" content="...">
        meta_pattern = re.compile(
            r'<meta[^>]+name=[\'"]([^\'"]*csrf[^\'"]*)[\'"][^>]+content=[\'"]([^\'"]+)[\'"]',
            re.IGNORECASE
        )
        for match in meta_pattern.finditer(html_content):
            meta_name = match.group(1)
            token_val = match.group(2)
            extracted[meta_name] = token_val
            self.active_csrf_tokens[meta_name] = token_val

        return extracted

    def request(
        self,
        method: str,
        path_or_url: str,
        params: Optional[Dict[str, Any]] = None,
        data: Optional[Any] = None,
        json: Optional[Any] = None,
        headers: Optional[Dict[str, str]] = None,
        files: Optional[Any] = None,
        auto_csrf: bool = True,
        allow_redirects: bool = True,
        timeout: Optional[float] = None,
    ) -> ResponseAudit:
        """
        Ejecuta una petición HTTP con medición de tiempo, gestión de CSRF
        y auditoría completa de respuesta.
        """
        url = self._resolve_url(path_or_url)
        req_headers = headers or {}
        req_timeout = timeout or self.default_timeout

        # Inyección automática de token CSRF en peticiones mutables si está disponible
        if auto_csrf and method.upper() in ["POST", "PUT", "DELETE", "PATCH"]:
            if isinstance(data, dict):
                for token_name, token_val in self.active_csrf_tokens.items():
                    if token_name not in data:
                        data[token_name] = token_val
            elif not data and self.active_csrf_tokens:
                # Agregar como cabecera si la petición es JSON
                if "X-CSRF-Token" not in req_headers and "X-CSRFToken" not in req_headers:
                    first_val = next(iter(self.active_csrf_tokens.values()))
                    req_headers["X-CSRF-Token"] = first_val

        start_time = time.perf_counter()
        raw_resp = self.session.request(
            method=method.upper(),
            url=url,
            params=params,
            data=data,
            json=json,
            files=files,
            headers=req_headers,
            allow_redirects=allow_redirects,
            timeout=req_timeout,
        )
        elapsed_ms = (time.perf_counter() - start_time) * 1000

        # Si la respuesta es HTML, intentar actualizar los tokens CSRF para próximas peticiones
        content_type = raw_resp.headers.get("Content-Type", "")
        if "text/html" in content_type:
            self.extract_csrf_tokens(raw_resp.text)

        return ResponseAudit(raw_resp, elapsed_ms)

    def get(self, path_or_url: str, **kwargs) -> ResponseAudit:
        return self.request("GET", path_or_url, **kwargs)

    def post(self, path_or_url: str, **kwargs) -> ResponseAudit:
        return self.request("POST", path_or_url, **kwargs)

    def put(self, path_or_url: str, **kwargs) -> ResponseAudit:
        return self.request("PUT", path_or_url, **kwargs)

    def delete(self, path_or_url: str, **kwargs) -> ResponseAudit:
        return self.request("DELETE", path_or_url, **kwargs)
