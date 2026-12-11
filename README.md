# qa_agent — Framework de Auditoría de Seguridad y QA

`qa_agent` es un framework de **auditoría de seguridad automatizada** orientado a
laboratorios CTF y a la validación de controles de seguridad en aplicaciones web.
Permite ejecutar de forma declarativa un banco de casos de prueba contra un
objetivo (el *victim_server*) y evaluar si cada control de seguridad resulta
**efectivo** o **fallido**, generando métricas de conformidad y reportes de
auditoría.

> ⚠️ **Uso autorizado únicamente.** Esta herramienta está diseñada para usarse
> contra sistemas de prueba propios o laboratorios en los que se cuenta con
> autorización explícita (entornos CTF, *victim_server* local). No debe usarse
> contra sistemas de terceros sin consentimiento.

---

## 🧩 Arquitectura modular

El framework se organiza en **6 módulos** que cubren la cadena completa de
auditoría, desde el reconocimiento hasta la validación de QA:

| Módulo | Nombre | Responsabilidad |
|--------|--------|-----------------|
| **1** | Reconocimiento | Mapeo de la superficie de ataque y descubrimiento de endpoints. |
| **2** | Enumeración | Identificación de tecnologías, servicios y parámetros. |
| **3** | Explotación | Ejecución de vectores de prueba (inyección, RCE, IDOR, etc.). |
| **4** | Post-explotación / Receptor C2 | Evaluación diferencial mediante callbacks canarios a un receptor controlado. |
| **5** | Reporte de auditoría | Consolidación de hallazgos (`Finding`) con severidad y CWE. |
| **6** | Banco de QA y validación de controles | Pruebas automatizadas que verifican que los controles de seguridad siguen siendo efectivos. |

Este repositorio contiene la implementación del **Módulo 6**, que valida de
forma repetible el estado de los controles de seguridad tras el endurecimiento
del objetivo.

---

## 📦 Estructura del Módulo 6

```
qa_agent/
  __init__.py
  benchmarks/
    __init__.py
    schema.py          # Modelos declarativos: ProbeDef, QAPassCriteria,
                       # TestCaseDef, AttemptLog, TestCaseResult, BenchmarkSummary
    evaluator.py       # BenchmarkRunner: carga del catálogo, ejecución y métricas
tests/
  __init__.py
  test_module6_benchmarks.py   # Pruebas unitarias y de integración
```

### Componentes clave

- **`schema.py`** — define las estructuras de datos declarativas:
  - `ProbeDef`: una sonda individual (método, parámetros, canario).
  - `QAPassCriteria`: criterios que definen si un control es efectivo.
  - `TestCaseDef`: caso de prueba completo (endpoint + regla + sondas).
  - `AttemptLog`: registro de cada intento de ejecución.
  - `TestCaseResult`: resultado consolidado, mapeable a un `Finding` del Módulo 5
    mediante `to_finding()`.
  - `BenchmarkSummary`: métricas agregadas, tasa de conformidad y exportación JSON.
  - Constantes de estado: `STATUS_CONTROL_EFECTIVO`, `STATUS_CONTROL_FALLIDO`,
    `STATUS_ERROR`.

- **`evaluator.py`** — contiene el motor `BenchmarkRunner`:
  - Carga un catálogo estándar de casos de prueba (niveles 1–5).
  - `run(levels=None, case_ids=None)`: ejecuta los casos seleccionados.
  - `_replace_canary_recursive(data, token)`: sustituye tokens canarios de forma
    recursiva en cualquier estructura de datos.
  - `to_audit_report(summary)`: convierte el resumen en un reporte de auditoría
    compatible con el Módulo 5.

---

## 🚀 Uso rápido

```python
from qa_agent.benchmarks.evaluator import BenchmarkRunner

runner = BenchmarkRunner(
    base_url="http://localhost:8080",
    receiver_url="http://127.0.0.1:8888",
)

# Ejecutar todo el banco
summary = runner.run()
print(f"Tasa de conformidad: {summary.compliance_rate}%")

# Ejecutar sólo ciertos casos
summary = runner.run(case_ids=["TC-L1-UNAUTH-USERS-API"])

# Exportar resultados
summary.export_json("resultado_qa.json")

# Convertir a reporte de auditoría (Módulo 5)
report = runner.to_audit_report(summary)
```

---

## 🧪 Ejecutar las pruebas

Las pruebas unitarias **no requieren** el servidor víctima y validan los
esquemas y el motor de ejecución:

```bash
python -m unittest tests.test_module6_benchmarks -v
```

Las pruebas de integración (`TestBenchmarkIntegrationLive`) se ejecutan sólo si
el *victim_server* (puerto 8080) y, opcionalmente, el receptor C2 (puerto 8888)
están disponibles; de lo contrario se omiten automáticamente (`skip`).

---

## 📋 Requisitos

- Python 3.8+
- El Módulo 6 usa únicamente la librería estándar. Para la ejecución en vivo y
  módulos previos, instala las dependencias opcionales:

```bash
pip install -r requirements.txt
```
