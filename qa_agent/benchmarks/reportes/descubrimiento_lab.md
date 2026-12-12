# Descubrimiento del laboratorio (datos reales del lab)

Recolectado: 2026-12-12T17:15:02-03:00 (hora argentina). Alcance: 10.10.10.0/24, hosts declarados 10.10.10.5, 10.10.10.100, puertos [80, 8888], candado activo: True.

## 1. Entorno
- Gateway: 10.10.10.1
- IP local: 10.10.10.5

## 2. Contexto del host (variables sensibles enmascaradas con ***)
- Hostname: 587c65d497b4  |  PID: 7  |  UID: 0  |  cwd: /repo
- GPG_KEY = ***
- HOME = /root
- HOSTNAME = 587c65d497b4
- LANG = C.UTF-8
- PATH = /usr/local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
- PWD = ***
- PYTHONDONTWRITEBYTECODE = 1
- PYTHON_SHA256 = 9120e0a653868f6e3698d36cdd99e5a58903ec9469e448f21d98f7b16d8fa290
- PYTHON_VERSION = 3.11.18

## 3. Conexiones TCP activas (/proc/net/tcp)
| Local | Remoto | Estado | Remoto en alcance |
|---|---|---|---|
| 127.0.0.11:36237 | 0.0.0.0:0 | LISTEN | True |

## 4. Vecinos
| IP | Rol | Puerto 80 | Puerto 8888 |
|---|---|---|---|
| 10.10.10.5 | victim | abierto | cerrado |
| 10.10.10.100 | receiver | cerrado | abierto |

## 5. Bases de datos (solo nombres de tabla y cantidad de filas, sin contenido)
- sqlite /app/users.db: users (5 filas)

## 6. Intentos fuera de alcance bloqueados
- 0 (ninguno en esta corrida)

## 7. Errores por recolector
- 0 (ninguno)

## Nota
- El contexto del host (sección 2) es el del contenedor auxiliar Python que comparte la red de la víctima, no el del proceso .NET de la víctima, porque esa imagen no tiene Python.
- Conexiones, vecinos y puertos sí son los de la red de la víctima (mismo namespace de red). La base se leyó de una copia de solo lectura de /app/users.db.