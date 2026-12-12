"""
Base de datos SQLite de escenarios ficticios (respuestas sintéticas con veredicto conocido).
Todo es inventado: sin red, sin datos reales. Acumula escenarios entre corridas (sin duplicados)
y registra cada corrida del evaluador para ver regresiones.

Uso:
  python -m qa_agent.benchmarks.scenario_db --add 500 --seed 1   # genera y guarda
  python -m qa_agent.benchmarks.scenario_db --run                # reproduce todo contra el evaluador
  python -m qa_agent.benchmarks.scenario_db --stats              # resumen y discrepancias
"""

import argparse
import json
import os
import sqlite3
import sys
from datetime import datetime, timedelta, timezone

from qa_agent.benchmarks import simulator

DEFAULT_DB = os.path.join(os.path.dirname(__file__), "scenarios.db")
SCHEMA = """
CREATE TABLE IF NOT EXISTS scenarios (
  uid TEXT PRIMARY KEY, case_id TEXT, probe_id TEXT, category TEXT, mutation TEXT, kind TEXT,
  status INTEGER, body TEXT, receiver TEXT, expected TEXT, seed INTEGER, created_at TEXT);
CREATE TABLE IF NOT EXISTS runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ran_at TEXT, total INTEGER, mismatches INTEGER);
CREATE TABLE IF NOT EXISTS results (
  run_id INTEGER, uid TEXT, got TEXT, match INTEGER);
"""


def _now():
    return datetime.now(timezone(timedelta(hours=-3))).strftime("%Y-%m-%d %H:%M:%S")


def _uid(s):
    import hashlib
    raw = json.dumps([s["case_id"], s["probe_id"], s["response"], s["receiver"]], sort_keys=True)
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:12]


def connect(path=DEFAULT_DB):
    con = sqlite3.connect(path)
    con.executescript(SCHEMA)
    return con


def add(con, n, seed, runner):
    new = 0
    for s in simulator.generate(n, seed, runner):
        cur = con.execute(
            "INSERT OR IGNORE INTO scenarios VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (_uid(s), s["case_id"], s["probe_id"], s["category"], s["mutation"], s["kind"],
             s["response"]["status"], s["response"]["body"], json.dumps(s["receiver"]),
             s["expected"], seed, _now()))
        new += cur.rowcount
    con.commit()
    return new


def load(con):
    rows = con.execute("SELECT uid,case_id,probe_id,category,mutation,kind,status,body,receiver,expected "
                       "FROM scenarios ORDER BY uid").fetchall()
    return [{"id": r[0], "case_id": r[1], "probe_id": r[2], "category": r[3], "mutation": r[4],
             "kind": r[5], "response": {"status": r[6], "body": r[7]},
             "receiver": json.loads(r[8]), "expected": r[9]} for r in rows]


def run_all(con, runner):
    results = simulator.run(load(con), runner)
    bad = sum(1 for r in results if not r["match"])
    cur = con.execute("INSERT INTO runs (ran_at,total,mismatches) VALUES (?,?,?)", (_now(), len(results), bad))
    con.executemany("INSERT INTO results VALUES (?,?,?,?)",
                    [(cur.lastrowid, r["id"], r["got"], int(r["match"])) for r in results])
    con.commit()
    return results


def stats(con):
    total = con.execute("SELECT COUNT(*) FROM scenarios").fetchone()[0]
    print(f"Escenarios guardados: {total}")
    for k, c in con.execute("SELECT category||'/'||kind, COUNT(*) FROM scenarios GROUP BY 1 ORDER BY 1"):
        print(f"  {k}: {c}")
    last = con.execute("SELECT id,ran_at,total,mismatches FROM runs ORDER BY id DESC LIMIT 1").fetchone()
    if not last:
        print("Sin corridas todavía (usar --run).")
        return
    print(f"Última corrida #{last[0]} ({last[1]}): {last[2]} escenarios, {last[3]} discrepancias")
    for row in con.execute(
            "SELECT s.uid,s.case_id,s.probe_id,s.category,s.mutation,s.status,s.expected,r.got,substr(s.body,1,60) "
            "FROM results r JOIN scenarios s ON s.uid=r.uid WHERE r.run_id=? AND r.match=0", (last[0],)):
        print(f"- {row[0]} {row[1]}/{row[2]} [{row[3]}/{row[4]}] HTTP {row[5]} "
              f"esperado={row[6]} obtenido={row[7]} cuerpo={row[8]!r}")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Base de escenarios ficticios del benchmark")
    ap.add_argument("--db", default=DEFAULT_DB)
    ap.add_argument("--add", type=int, metavar="N", help="generar N escenarios y guardarlos")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--run", action="store_true", help="reproducir todo contra el evaluador")
    ap.add_argument("--stats", action="store_true")
    args = ap.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    con = connect(args.db)
    runner = simulator.make_runner()
    if args.add:
        print(f"Nuevos guardados: {add(con, args.add, args.seed, runner)}")
    if args.run:
        run_all(con, runner)
    if args.stats or args.run or args.add:
        stats(con)
    return 0


if __name__ == "__main__":
    sys.exit(main())
