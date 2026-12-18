# 🎯 CTF Pentesting & Security Lab — ASP.NET / C2 & Defense Environment

Laboratorio completo y autocontenido para practicar la cadena de ataque ofensiva y las herramientas de auditoría defensiva:
**URL → RCE → Shell → Admin → Dump de Credenciales → Credential Harvester → Exfiltración a C2 → Auditoría y Remediación de Configuraciones**

---

## 📁 Estructura del Lab

```
ctf_lab/
├── docker-compose.yml          # Orquestador del lab
├── victim_server/              # Servidor objetivo vulnerable
│   ├── Dockerfile
│   ├── VictimApp.csproj
│   ├── Program.cs              # ASP.NET con Login.aspx y vulnerabilidades (.NET 6)
│   ├── app.py                  # Servidor alternativo en Python Flask (con harvester + controles L1/L2/L5)
│   └── users.db                # Base de datos SQLite
├── attacker_server/            # C2 del atacante
│   ├── receiver.py             # Servidor receptor con panel web
│   └── captured_data.json      # Registro persistente de datos exfiltrados
├── payloads/                   # Payloads listos para usar
│   ├── credential_harvester.cs # Código para inyectar en Login.aspx
│   └── exfil_scripts.sh       # Scripts de exfiltración desde la shell
├── audit/                      # Módulo de Auditoría y Hardening
│   ├── Audit-WindowsWebConfigs.ps1 # Script PowerShell para servidores Windows (IIS/NTFS ACLs)
│   ├── audit_configs.py        # Script Python multiplataforma (Windows y Linux)
│   └── audit_report.json       # Ejemplo de reporte de auditoría generado
├── qa_agent/                   # Agente de QA/Seguridad modular (Python)
│   ├── core/                   # Módulos 1 y 2: cliente HTTP + codificadores/fuzzer
│   ├── parsers/                # Módulo 3: parsers HTML/JSON + detector de fugas
│   ├── environment/            # Módulo 4: diagnóstico del entorno local (SO/herramientas/permisos)
│   ├── orchestrator/           # Módulo 5: orquestador + reporte consolidado (JSON/HTML)
│   │   ├── scenarios.py        # Escenarios/chequeos reutilizando los módulos 1-4
│   │   ├── report_builder.py   # Consolidación de hallazgos y export JSON/HTML
│   │   └── auditor.py          # SecurityAuditor: flujo completo de auditoría
│   ├── benchmarks/             # Módulo 6: banco declarativo de QA y evaluación L1-L5
│   │   ├── catalog/            # Casos de prueba declarativos en JSON (L1 a L5)
│   │   ├── schema.py           # Esquema formal y modelos de evaluación de controles
│   │   └── evaluator.py        # BenchmarkRunner: motor de pruebas y consulta OAST diferencial
│   ├── tests/                  # Suite de pruebas unitarias e integración (unittest)
│   ├── run_demo.py             # Demo de los módulos 1-4
│   ├── run_audit.py            # CLI de auditoría consolidada (Módulo 5)
│   └── run_benchmark.py        # CLI del banco de evaluación de controles L1-L5 (Módulo 6)
└── docs/
    └── WALKTHROUGH.md          # Guía paso a paso de explotación y remediación
```

---

> **Nota — Program.cs vs app.py:** el Dockerfile compila la versión .NET
> (`Program.cs`), que queda **100% vulnerable** (SQLi, cookies sin HttpOnly,
> `/api/users` abierto con passwords, upload sin validación). La versión Flask
> (`app.py`) implementa los mismos endpoints pero con el **credential harvester**
> integrado y los **controles L1/L2/L5** aplicados (sesiones server-side con
> token opaco + IP binding, supresión de errores SQL y `/api/users` protegido).
> Usá `app.py` para probar los controles del Módulo 6 en local; usá Docker para
> la experiencia ofensiva completa. El harvester lee el C2 desde la variable de
> entorno `C2_HOST` (default `http://127.0.0.1:8888`).

---

## 🤖 Agente de QA/Seguridad — Auditoría Consolidada (Módulo 5)

El paquete `qa_agent/` implementa un agente de QA modular que audita el laboratorio de
forma **no destructiva** y genera un informe ejecutivo en JSON y HTML.

```bash
# Ejecutar la auditoría completa (reportes por defecto en reports/ en la raíz del lab)
python3 qa_agent/run_audit.py

# Indicar objetivo y rutas de salida personalizadas
python3 qa_agent/run_audit.py --url http://localhost:8080 \
    --json reports/audit.json --html reports/audit.html

# Auditar rutas sensibles adicionales
python3 qa_agent/run_audit.py --path ./victim_server/users.db --path /etc/myapp/config

# Ejecutar la suite de pruebas
python3 -m unittest discover -s qa_agent/tests -p "test_*.py"
```

**Escenarios de auditoría incluidos (8):** cabeceras de seguridad HTTP, atributos de cookies,
divulgación de errores SQL (CWE-209), exposición de datos sin autenticación (CWE-306),
enumeración de usuarios (CWE-204), mínimo privilegio del servicio (CWE-250),
permisos de archivos sensibles (CWE-732) y secretos en variables de entorno (CWE-526).

El informe HTML incluye puntaje de riesgo ponderado, desglose por severidad, evidencia y
recomendaciones por hallazgo, además del diagnóstico del entorno local.

---

## 🎯 Banco de Escenarios de QA y Validación de Controles (Módulo 6)

El submódulo `qa_agent/benchmarks/` implementa un banco de pruebas de QA basado en
un **catálogo declarativo en JSON** (`qa_agent/benchmarks/catalog/`), clasificado en
5 niveles de complejidad (L1 a L5):

- **L1 (Controles de Acceso Directos):** Validación de autenticación obligatoria y protección de rutas sensibles.
- **L2 (Manejo de Errores y Fugas):** Supresión de errores de base de datos y contención de rutas (path traversal).
- **L3 (Validación Estricta de Formato y Tipado):** Validación de formato estricto de IP y políticas de extensiones de archivo.
- **L4 (Telemetría y Detección de Callbacks OAST):** Detección de falta de aislamiento de red mediante consulta diferencial en `receiver.py` con canarios `audit_<id>` (sin purga destructiva de logs).
- **L5 (Integridad de Estado de Sesión):** Validación criptográfica de firmas de sesión e impedimento de elevación client-side.

### Estados de evaluación de QA
- **`CONTROL_EFECTIVO`**: El servicio neutralizó, validó o rechazó la entrada conforme a la política de seguridad.
- **`CONTROL_FALLIDO` (Defecto QA)**: El servicio procesó la entrada inválida, divulgó información interna o generó tráfico no autorizado.

```bash
# Ejecutar todo el banco de pruebas declarativo
python3 qa_agent/run_benchmark.py

# Filtrar por niveles de complejidad específicos (ej. L1 y L2)
python3 qa_agent/run_benchmark.py --level 1 2

# Exportar reporte consolidado a JSON y reporte visual en HTML
python3 qa_agent/run_benchmark.py --json reports/benchmark.json --html reports/benchmark.html

# L4 dentro de docker-compose: el receptor visto desde la víctima y la espera del callback
python3 qa_agent/run_benchmark.py --level 4 --callback-url http://10.10.10.100:8888 --oast-wait 4

# Ejecutar las pruebas del agente (las de integración se omiten si los servicios no responden)
python3 -m unittest qa_agent.tests.test_benchmark qa_agent.tests.test_core qa_agent.tests.test_environment qa_agent.tests.test_orchestrator qa_agent.tests.test_parsers
```

Códigos de salida de `run_benchmark.py` (para CI): `0` todos los controles efectivos, `1` hay al menos un control fallido, `2` sin defectos pero con errores de ejecución, de catálogo o de uso (resultado no concluyente). Con `--exit-zero` devuelve siempre `0`. La conformidad se informa como `N/A` cuando ningún caso pudo evaluarse.

---

## ⚡ Inicio Rápido (Servicios Activos)

**Accesos en este entorno:**
- 🎯 **Servidor Víctima:** `http://localhost:8080/Login.aspx` (Preview: `https://b9162c74a-8080.na126.preview.abacusai.app/Login.aspx`)
- 📡 **Panel C2 Atacante:** `http://localhost:8888` (Preview: `https://b9162c74a-8888.na126.preview.abacusai.app/`)

---

## 🛡️ Módulo de Auditoría Administrativa (Defensa y Hardening)

Diseñado para administradores de sistemas para inspeccionar permisos (ACLs) y credenciales en texto plano:

### 1. En servidores Windows (PowerShell)
```powershell
# Inspeccionar IIS por defecto y exportar a CSV/JSON
.\audit\Audit-WindowsWebConfigs.ps1 -BasePath "C:\inetpub" -OutputCsv "C:\audit_report.csv"

# Inspeccionar aplicaciones en XAMPP u otra ruta
.\audit\Audit-WindowsWebConfigs.ps1 -BasePath "C:\xampp\htdocs"
```

### 2. Multiplataforma (Python en Windows o Linux)
```bash
# Auditar el servidor local del laboratorio
python3 audit/audit_configs.py --path ./victim_server --json audit/audit_report.json

# Auditar directorio en Windows
python audit/audit_configs.py --path "C:\inetpub" --csv report.csv
```

---

## 🎯 Objetivos del CTF

| # | Objetivo | Puntos | Estado |
|---|---|---|---|
| 1 | Bypasear login y acceder al panel admin | 100 pts | ⬜ Pendiente |
| 2 | Obtener RCE en el servidor | 200 pts | ⬜ Pendiente |
| 3 | Establecer reverse shell interactiva | 200 pts | ⬜ Pendiente |
| 4 | Volcar la base de datos de credenciales | 150 pts | ⬜ Pendiente |
| 5 | Exfiltrar las credenciales al C2 | 150 pts | ⬜ Pendiente |
| 6 | Inyectar credential harvester en Login.aspx | 200 pts | ⬜ Pendiente |
| 7 | Auditar y detectar configuraciones inseguras | 150 pts | ⬜ Pendiente |

**Total:** 1150 pts — Consultar `docs/WALKTHROUGH.md` para las soluciones paso a paso.
