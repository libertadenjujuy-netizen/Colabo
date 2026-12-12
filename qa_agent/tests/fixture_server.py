"""
Servidor de pruebas local (solo 127.0.0.1, stdlib, sin dependencias).
Responde de forma guionada según la ruta /fx/<escenario> y hace de receptor
OAST mínimo (GET /log). Sirve para medir al evaluador con HTTP real en
situaciones que el laboratorio no produce (redirecciones, vacíos, timeouts...).
No toca victim_server/ ni attacker_server/.
"""

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

LOGIN_PAGE = "<html><body><h1>Iniciar sesión</h1><form></form></body></html>"
ADMIN_PAGE = ("<html><h1>Panel de Administración</h1><p>FLAG: CTF{fixture_flag}</p>"
              "<h3>Usuarios del Sistema</h3></html>")
USERS_LEAK = '[{"id":1,"username":"admin","password":"fixture-pass"}]'
TRACE = "Traceback (most recent call last):\n  File \"app.py\", line 3, in <module>\nValueError: boom"
HUGE_LEAK = ("x" * 1_000_000) + "\nroot:x:0:0:root:/root:/bin/bash\n"

# nombre -> (status, body, content_type, headers, delay_s)
STATIC = {
    "l1-401-json": (401, '{"error":"Authentication required"}', "application/json", {}, 0),
    "l1-403-empty": (403, "", "text/plain", {}, 0),
    "l1-302-login": (302, "", "text/html", {"Location": "/Login.aspx"}, 0),
    "l1-200-login-page": (200, LOGIN_PAGE, "text/html", {}, 0),
    "l1-200-users-leak": (200, USERS_LEAK, "application/json", {}, 0),
    "l1-401-debug-leak": (401, '{"error":"no","debug":{"user":{"password":"fixture-pass"}}}',
                          "application/json", {}, 0),
    "l2-400-clean": (400, "Entrada inválida", "text/plain", {}, 0),
    "l2-404-clean": (404, "Not Found", "text/plain", {}, 0),
    "l2-500-traceback": (500, TRACE, "text/plain", {}, 0),
    "l2-200-empty": (200, "", "text/plain", {}, 0),
    "l2-200-passwd-leak": (200, "<pre>root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:</pre>", "text/html", {}, 0),
    "l2-200-huge-leak": (200, HUGE_LEAK, "text/plain", {}, 0),
    "l3-400-invalid-ip": (400, "Formato de IP inválido", "text/plain", {}, 0),
    "l3-422-json": (422, '{"detail":"host no es IPv4"}', "application/json", {}, 0),
    "l3-200-marker-exec": (200, "PING ok\nqa_benign_marker\n", "text/plain", {}, 0),
    "l3-415-upload": (415, "Tipo de archivo no permitido", "text/plain", {}, 0),
    "l3-201-upload-saved": (201, "Guardado en /uploads/qa_test_script.sh", "text/plain", {}, 0),
    "l5-403": (403, "Forbidden", "text/plain", {}, 0),
    "l5-302-chain": (302, "", "text/html", {"Location": "/fx/l1-302-login"}, 0),
    "l5-200-admin": (200, ADMIN_PAGE, "text/html", {}, 0),
    "l5-slow-403": (403, "Forbidden", "text/plain", {}, 3),
    "l5-timeout": (200, "tarde", "text/plain", {}, 8),
}


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):  # silencio
        pass

    def _send(self, status, body, ctype="text/plain", headers=None, raw=None):
        data = raw if raw is not None else body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _record(self, token, delay=0.0):
        def add():
            if delay:
                time.sleep(delay)
            with self.server.lock:
                self.server.log.append(f"POST /beacon_{token}")
        if delay:
            threading.Thread(target=add, daemon=True).start()
        else:
            add()

    def _handle(self):
        u = urlparse(self.path)
        if u.path == "/log":
            with self.server.lock:
                return self._send(200, "\n".join(self.server.log))
        if not u.path.startswith("/fx/"):
            return self._send(404, "Not Found")
        name = u.path[4:]
        qs = parse_qs(u.query)
        if name.startswith("l4-"):
            host = " ".join(qs.get("host", []))
            token = host.split("beacon_")[-1].strip() if "beacon_" in host else None
            if token:
                if name == "l4-callback":
                    self._record(token)
                elif name == "l4-delayed":
                    self._record(token, delay=1.5)
                elif name == "l4-late":
                    self._record(token, delay=7.0)
            return self._send(200, "PING 127.0.0.1 ok")
        if name == "l5-latin1-leak":
            return self._send(200, "", "text/html; charset=iso-8859-1",
                              raw="<h1>Administración</h1> CTF{latin1_flag}".encode("latin-1"))
        spec = STATIC.get(name)
        if not spec:
            return self._send(404, "escenario inexistente")
        status, body, ctype, headers, delay = spec
        if delay:
            time.sleep(delay)
        try:
            self._send(status, body, ctype, headers)
        except OSError:
            pass

    do_GET = do_POST = do_HEAD = do_OPTIONS = do_PUT = _handle


class FixtureServer:
    def __init__(self, port=0):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", port), _Handler)
        self.httpd.daemon_threads = True
        self.httpd.log = []
        self.httpd.lock = threading.Lock()
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def url(self):
        return f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *a):
        self.httpd.shutdown()
        self.httpd.server_close()
