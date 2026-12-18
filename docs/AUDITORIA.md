# 📋 Informe de Auditoría — Colabo (CTF Lab)

> **Fecha:** 2026-12-18 · **Alcance:** repo completo (145 archivos) · **Método:** revisión estática + ejecución de suite de tests + verificación de hashes/estado git.

---

## Resumen ejecutivo

Laboratorio CTF autocontenido (víctima ASP.NET/Flask + C2 receiver + payloads + módulo de auditoría + agente QA modular). **Estado general: sólido.** La suite de tests pasa completa (130 tests, 0 fallos) y la arquitectura del `qa_agent` es la mejor pieza del repo. Los hallazgos se concentran en **higiene de repositorio** (duplicados y artefactos de runtime versionados) y **deriva documental** entre las dos implementaciones de la víctima.

## Tests (verificados en ejecución)

| Módulo | Tests | Resultado |
|---|---|---|
| test_core | 6 | OK (2 skip) |
| test_parsers | 10 | OK (2 skip) |
| test_environment | 12 | OK (1 skip) |
| test_orchestrator | 9 | OK (2 skip) |
| test_corpus | 7 | OK |
| test_lab_discovery | 14 | OK |
| test_benchmark | 72 | OK (4 skip) |
| **Total** | **130** | **0 fallos** |

El mensaje `[ABORTADO] No se pudo determinar el gateway por defecto` es el candado de alcance de `lab_discovery` detectando ejecución fuera del entorno Docker — comportamiento esperado, no es un fallo.

## Hallazgos y resolución

| # | Hallazgo | Severidad | Resolución |
|---|---|---|---|
| 1 | `Audit-WindowsWebConfigs.ps1` duplicado byte a byte en raíz y `audit/` | Media | ✅ Eliminado de la raíz (queda `audit/`) |
| 2 | `captured_data.json` de runtime (con credenciales capturadas en pruebas) versionado en la raíz | Media | ✅ `git rm --cached` + `.gitignore` |
| 3 | `users.db.bak` con credenciales + tabla sessions versionado (`.gitignore` tenía `*.db` pero no `*.bak`) | Media | ✅ `git rm --cached` + `.gitignore` (`*.bak`) |
| 4 | `ctf_lab.bundle` (git bundle con refs deepagent) versionado | Baja | ✅ `git rm --cached` + `.gitignore` (`*.bundle`) |
| 5 | `.abacus.donotdelete` (blob cifrado de la plataforma) versionado | Baja | ✅ `git rm --cached` + `.gitignore` |
| 6 | Deriva Program.cs ↔ app.py: el README/docstring afirmaban equivalencia total, pero app.py tiene harvester + controles L1/L2/L5 | Media | ✅ Docstring de app.py y README corregidos con nota explícita |
| 7 | `C2_HOST` hardcodeado a `127.0.0.1:8888` en app.py (inútil dentro del contenedor víctima) | Media | ✅ configurable vía variable de entorno `C2_HOST` |
| 8 | Credenciales inconsistentes: `init_db.py` sembraba usuarios distintos al Dockerfile y al HTML del panel admin | Media | ✅ `init_db.py` alineado como espejo del Dockerfile |
| 9 | `flask` faltaba en `requirements.txt` | Baja | ✅ agregado (`flask>=3.0.0`) |
| 10 | Trabajo sin commitear (5 modificados + `estatico.py`) | Baja | ✅ commiteado |

## Notas aceptadas (riesgo consciente de lab)

- `receiver.py`: panel C2 sin autenticación, `/clear` destructivo por GET, CORS `*`, sin límite de `Content-Length`, `HTTPServer` de un solo hilo. **Aceptado**: es el C2 del atacante.
- `app.py` `/upload`: path traversal vía `filename` (`../`). **Aceptado**: parte de la superficie vulnerable; no figura en el catálogo L3 (candidato a futuro caso de prueba).
- `qa_agent/benchmarks/scenarios.db` (762 KB) y `reportes/muestra50.db`: binarios versionados. **Aceptado**: `scenarios.db` es funcional (base de escenarios del benchmark).
- `docker-compose.yml` con `version: '3.8'` deprecado. **Cosmético.**
- WALKTHROUGH.md / pentest_ctf_strategy.md con apariencia de mojibake en PowerShell 5.1: solo la consola; los archivos están en UTF-8 correcto.