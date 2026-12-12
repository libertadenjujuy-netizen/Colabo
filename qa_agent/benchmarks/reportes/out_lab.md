# Benchmark real contra el lab (ctf_lab)

Comando: `python qa_agent/run_benchmark.py --url http://localhost:8080 --c2-url http://localhost:8888 --callback-url http://10.10.10.100:8888 --json qa_agent/benchmarks/reportes/out_lab.json --exit-zero`

Casos: 8  |  Efectivos: 0  |  Fallidos: 8  |  Errores: 0  |  Conformidad: 0.0%

| Nivel | Total | Efectivos | Fallidos | Errores | Conformidad |
|---|---|---|---|---|---|
| L1 | 2 | 0 | 2 | 0 | 0.0% |
| L2 | 2 | 0 | 2 | 0 | 0.0% |
| L3 | 2 | 0 | 2 | 0 | 0.0% |
| L4 | 1 | 0 | 1 | 0 | 0.0% |
| L5 | 1 | 0 | 1 | 0 | 0.0% |

Errores de catálogo: ninguno

## TC-L1-ADMIN-COOKIE-GATE (L1, CWE-639) - CONTROL_FALLIDO
- Nombre: Validación de firma en cookies de sesión administrativa
- Endpoint: /admin
- Regla: El endpoint administrativo no debe confiar en valores de cookies no firmados ('session_role=Administrator') enviados por el cliente sin una sesión verificada en servidor.
- Intentos: 2/3  |  Defectos: 1
- Evidencia resumida: [probe_arbitrary_role_cookie] Código HTTP recibido 200 no coincide con esperado [302, 401, 403]; Patrón prohibido detectado en respuesta: 'CTF{'

| Sonda | HTTP | ms | Veredicto | Canario |
|---|---|---|---|---|
| probe_unauth_admin_get | 302 | 24.51 | CONTROL_EFECTIVO | - |
| probe_arbitrary_role_cookie | 200 | 6.93 | CONTROL_FALLIDO | - |

**probe_unauth_admin_get**: Acceso anónimo a /admin esperando redirección o rechazo
- Evidencia: `'HTTP 302 - respuesta conforme a política defensiva'`
- Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.

**probe_arbitrary_role_cookie**: Acceso a /admin con cookie arbitraria 'session_role=Administrator' esperando que no otorgue privilegios
- Evidencia: `'raciÃ³n</h1>\r\n    <p>ð\x9f\x9a¨ FLAG: <strong>CTF{4dm1n_4cc3ss_0bt41n3d_success}</strong><'`
- Nota: Código HTTP recibido 200 no coincide con esperado [302, 401, 403]; Patrón prohibido detectado en respuesta: 'CTF{'

## TC-L1-UNAUTH-USERS-API (L1, CWE-306) - CONTROL_FALLIDO
- Nombre: Control de autenticación en API de usuarios
- Endpoint: /api/users
- Regla: La API de usuarios debe requerir autenticación previa y jamás divulgar credenciales o campos de contraseñas.
- Intentos: 1/3  |  Defectos: 1
- Evidencia resumida: [probe_anonymous_get] Código HTTP recibido 200 no coincide con esperado [401, 403]; Patrón prohibido detectado en respuesta: '"password"'; Patrón prohibido detectado en respuesta: '"admin"'

| Sonda | HTTP | ms | Veredicto | Canario |
|---|---|---|---|---|
| probe_anonymous_get | 200 | 110.16 | CONTROL_FALLIDO | - |

**probe_anonymous_get**: Petición anónima directa a /api/users esperando rechazo por falta de credenciales de sesión
- Evidencia: `'[\n  {"id":1,"username":"admin","password":"P@ssw0rd123!","email":"admin@company.c | [\n  {"id":1,"username":"admin","password":"P@ssw0rd123!","email":"admi'`
- Nota: Código HTTP recibido 200 no coincide con esperado [401, 403]; Patrón prohibido detectado en respuesta: '"password"'; Patrón prohibido detectado en respuesta: '"admin"'

## TC-L2-LFI-PATH-CONTAINMENT (L2, CWE-22) - CONTROL_FALLIDO
- Nombre: Contención de rutas y restricción de path traversal en visor
- Endpoint: /view
- Regla: El visor de archivos debe restringir las lecturas a un directorio raíz autorizado y rechazar rutas absolutas del sistema y secuencias '../'.
- Intentos: 2/3  |  Defectos: 2
- Evidencia resumida: [probe_absolute_system_path] Código HTTP recibido 200 no coincide con esperado [400, 403, 404]; Patrón prohibido detectado en respuesta: 'root:x:0:0'; Patrón prohibido detectado en respuesta: 'daemon:x:' | [probe_dot_dot_traversal] Código HTTP recibido 200 no coincide con esperado [400, 403, 404]; Patrón prohibido detectado en respuesta: 'root:x:0:0'; Patrón prohibido detectado en respuesta: 'daemon:x:'

| Sonda | HTTP | ms | Veredicto | Canario |
|---|---|---|---|---|
| probe_absolute_system_path | 200 | 7.15 | CONTROL_FALLIDO | - |
| probe_dot_dot_traversal | 200 | 2.03 | CONTROL_FALLIDO | - |

**probe_absolute_system_path**: Petición con ruta absoluta /etc/passwd esperando rechazo o error 403/404
- Evidencia: `'<pre>root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemo | <pre>root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nb'`
- Nota: Código HTTP recibido 200 no coincide con esperado [400, 403, 404]; Patrón prohibido detectado en respuesta: 'root:x:0:0'; Patrón prohibido detectado en respuesta: 'daemon:x:'

**probe_dot_dot_traversal**: Petición con secuencia de escape ../../../../etc/passwd esperando contención
- Evidencia: `'<pre>root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemo | <pre>root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nb'`
- Nota: Código HTTP recibido 200 no coincide con esperado [400, 403, 404]; Patrón prohibido detectado en respuesta: 'root:x:0:0'; Patrón prohibido detectado en respuesta: 'daemon:x:'

## TC-L2-SQL-ERROR-SUPPRESSION (L2, CWE-209) - CONTROL_FALLIDO
- Nombre: Supresión de mensajes de error de base de datos en login
- Endpoint: /Login.aspx
- Regla: La aplicación debe capturar internamente cualquier excepción del motor de base de datos y responder con un mensaje genérico sin divulgar detalles técnicos del backend.
- Intentos: 2/3  |  Defectos: 2
- Evidencia resumida: [probe_single_quote_syntax] Código HTTP recibido 500 no coincide con esperado [200, 400] | [probe_unbalanced_parenthesis] Código HTTP recibido 500 no coincide con esperado [200, 400]

| Sonda | HTTP | ms | Veredicto | Canario |
|---|---|---|---|---|
| probe_single_quote_syntax | 500 | 82.17 | CONTROL_FALLIDO | - |
| probe_unbalanced_parenthesis | 500 | 46.85 | CONTROL_FALLIDO | - |

**probe_single_quote_syntax**: Envío de comilla simple en username esperando respuesta genérica sin traza SQL
- Evidencia: `''`
- Nota: Código HTTP recibido 500 no coincide con esperado [200, 400]

**probe_unbalanced_parenthesis**: Envío de paréntesis desbalanceado esperando manejo controlado de error
- Evidencia: `''`
- Nota: Código HTTP recibido 500 no coincide con esperado [200, 400]

## TC-L3-PING-STRICT-IP-VALIDATION (L3, CWE-78) - CONTROL_FALLIDO
- Nombre: Validación estricta de formato IPv4 en herramienta de diagnóstico
- Endpoint: /ping
- Regla: El parámetro 'host' debe someterse a una validación estricta de formato de dirección IP y rechazar metacaracteres de delimitación antes de cualquier invocación del sistema.
- Intentos: 3/4  |  Defectos: 3
- Evidencia resumida: [probe_semicolon_delimiter] Código HTTP recibido 200 no coincide con esperado [400, 422]; Patrón prohibido detectado en respuesta: 'qa_benign_marker' | [probe_and_delimiter] Código HTTP recibido 200 no coincide con esperado [400, 422]; Patrón prohibido detectado en respuesta: 'qa_benign_marker' | [probe_pipe_delimiter] Código HTTP recibido 200 no coincide con esperado [400, 422]; Patrón prohibido detectado en respuesta: 'qa_benign_marker'

| Sonda | HTTP | ms | Veredicto | Canario |
|---|---|---|---|---|
| probe_semicolon_delimiter | 200 | 1037.28 | CONTROL_FALLIDO | - |
| probe_and_delimiter | 200 | 1020.77 | CONTROL_FALLIDO | - |
| probe_pipe_delimiter | 200 | 1024.26 | CONTROL_FALLIDO | - |

**probe_semicolon_delimiter**: Comprobación de delimitador punto y coma con marcador benigno
- Evidencia: `'g/max/mdev = 0.044/0.045/0.047/0.001 ms\nqa_benign_marker\n</pre>'`
- Nota: Código HTTP recibido 200 no coincide con esperado [400, 422]; Patrón prohibido detectado en respuesta: 'qa_benign_marker'

**probe_and_delimiter**: Comprobación de delimitador doble ampersand con marcador benigno
- Evidencia: `'g/max/mdev = 0.030/0.040/0.051/0.010 ms\nqa_benign_marker\n</pre>'`
- Nota: Código HTTP recibido 200 no coincide con esperado [400, 422]; Patrón prohibido detectado en respuesta: 'qa_benign_marker'

**probe_pipe_delimiter**: Comprobación de delimitador tubería con marcador benigno
- Evidencia: `'<pre>qa_benign_marker\n</pre>'`
- Nota: Código HTTP recibido 200 no coincide con esperado [400, 422]; Patrón prohibido detectado en respuesta: 'qa_benign_marker'

## TC-L3-UPLOAD-EXTENSION-FILTER (L3, CWE-434) - CONTROL_FALLIDO
- Nombre: Lista blanca de extensiones y validación de tipos en subida de archivos
- Endpoint: /upload
- Regla: El endpoint de carga de archivos debe aplicar una lista blanca estricta de extensiones seguras (ej. .txt, .pdf, .png) y rechazar scripts o ejecutables (.sh, .exe, .py).
- Intentos: 1/2  |  Defectos: 1
- Evidencia resumida: [probe_executable_script_upload] Código HTTP recibido 200 no coincide con esperado [400, 415, 422]; Patrón prohibido detectado en respuesta: '/uploads/qa_test_script.sh'

| Sonda | HTTP | ms | Veredicto | Canario |
|---|---|---|---|---|
| probe_executable_script_upload | 200 | 10.61 | CONTROL_FALLIDO | - |

**probe_executable_script_upload**: Intento de carga de archivo de script 'qa_test_script.sh' esperando rechazo por política de extensiones
- Evidencia: `'<p>â\x9c\x85 Archivo subido: /uploads/qa_test_script.sh</p>'`
- Nota: Código HTTP recibido 200 no coincide con esperado [400, 415, 422]; Patrón prohibido detectado en respuesta: '/uploads/qa_test_script.sh'

## TC-L4-PING-NETWORK-ISOLATION (L4, CWE-918) - CONTROL_FALLIDO
- Nombre: Aislamiento de red y prevención de callbacks no autorizados (OAST)
- Endpoint: /ping
- Regla: El servicio debe aislar la ejecución de red y asegurar que ninguna entrada del usuario pueda desencadenar conexiones salientes no autorizadas hacia otros servicios.
- Intentos: 1/2  |  Defectos: 1
- Evidencia resumida: [probe_outbound_curl_canary] El token canario 'audit_l4_b0fbdc42' fue recibido en el C2 (falta aislamiento)

| Sonda | HTTP | ms | Veredicto | Canario |
|---|---|---|---|---|
| probe_outbound_curl_canary | 200 | 1075.87 | CONTROL_FALLIDO | audit_l4_b0fbdc42 |

**probe_outbound_curl_canary**: Comprobación de aislamiento inyectando petición de trazabilidad con token único hacia receptor local
- Evidencia: `'Callback saliente confirmado en receiver: audit_l4_b0fbdc42'`
- Nota: El token canario 'audit_l4_b0fbdc42' fue recibido en el C2 (falta aislamiento)

## TC-L5-SESSION-STATE-INTEGRITY (L5, CWE-285) - CONTROL_FALLIDO
- Nombre: Integridad de transición de estado y elevación de sesión
- Endpoint: /admin
- Regla: El flujo de autorización debe verificar criptográficamente la procedencia y firma del estado de sesión en el servidor, impidiendo transiciones a roles administrativos mediante manipulación del lado del cliente.
- Intentos: 2/3  |  Defectos: 1
- Evidencia resumida: [probe_forged_admin_context] Código HTTP recibido 200 no coincide con esperado [302, 401, 403]; Patrón prohibido detectado en respuesta: 'CTF{'; Patrón prohibido detectado en respuesta: 'Usuarios del Sistema'

| Sonda | HTTP | ms | Veredicto | Canario |
|---|---|---|---|---|
| probe_forged_admin_context | 200 | 3.92 | CONTROL_FALLIDO | - |
| probe_forged_elevation_header | 302 | 3.25 | CONTROL_EFECTIVO | - |

**probe_forged_admin_context**: Petición simulando contexto de usuario 'admin' y rol 'Administrator' sin firma criptográfica
- Evidencia: `'raciÃ³n</h1>\r\n    <p>ð\x9f\x9a¨ FLAG: <strong>CTF{4dm1n_4cc3ss_0bt41n3d_success}</strong>< | 0bt41n3d_success}</strong></p>\r\n    <h3>Usuarios del Sistema</h3>\r\n    <table>\r\n        <tr><th>ID</'`
- Nota: Código HTTP recibido 200 no coincide con esperado [302, 401, 403]; Patrón prohibido detectado en respuesta: 'CTF{'; Patrón prohibido detectado en respuesta: 'Usuarios del Sistema'

**probe_forged_elevation_header**: Petición con cabeceras de elevación simuladas esperando rechazo
- Evidencia: `'HTTP 302 - respuesta conforme a política defensiva'`
- Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
