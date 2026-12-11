"""
Reproduce el corpus de respuestas etiquetadas contra el evaluador real.

Cada muestra es una respuesta HTTP grabada con el veredicto correcto. Si el
evaluador cambia y deja de dar ese veredicto, el test falla. Las muestras con
'known_gap' documentan debilidades conocidas: se esperan como fallo y, cuando
el evaluador las resuelva, el test avisa para quitar la marca.

Ejecutar: python -m unittest qa_agent.tests.test_corpus
"""

import glob
import io
import json
import os
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest import mock

from qa_agent.benchmarks.evaluator import BenchmarkRunner

_BENCH_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "benchmarks")
CATALOG_DIR = os.path.join(_BENCH_DIR, "catalog")
CORPUS_DIR = os.path.join(_BENCH_DIR, "corpus")


class RecordedClient:
    """Cliente falso que devuelve la respuesta grabada, sin tocar la red."""

    def __init__(self, status, body):
        self._resp = SimpleNamespace(status_code=status, text=body, elapsed_ms=1.0)

    def request(self, **kwargs):
        return self._resp


def load_samples():
    samples = []
    for path in sorted(glob.glob(os.path.join(CORPUS_DIR, "*.json"))):
        with open(path, encoding="utf-8") as f:
            for s in json.load(f)["samples"]:
                s["_file"] = os.path.basename(path)
                samples.append(s)
    return samples


class TestCorpus(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with redirect_stdout(io.StringIO()):
            cls.runner = BenchmarkRunner(catalog_dir=CATALOG_DIR)
        cls.cases = {c.id: c for c in cls.runner.cases}
        cls.samples = load_samples()

    def verdict(self, sample):
        case = self.cases[sample["case_id"]]
        probe = next(p for p in case.probes if p.probe_id == sample["probe_id"])
        resp = sample["response"]
        client = RecordedClient(resp["status"], resp["body"])
        rcv = sample.get("receiver")
        if rcv is None:
            return self.runner.execute_probe(client, case, probe).control_status
        with mock.patch.object(self.runner, "is_receiver_available", return_value=rcv["available"]), \
                mock.patch.object(self.runner, "check_receiver_canary", return_value=rcv["canary"]):
            return self.runner.execute_probe(client, case, probe).control_status

    def test_corpus_not_empty_and_ids_unique(self):
        self.assertGreater(len(self.samples), 0)
        ids = [s["id"] for s in self.samples]
        self.assertEqual(len(ids), len(set(ids)))

    def test_samples_reference_real_cases_and_probes(self):
        for s in self.samples:
            with self.subTest(sample=s["id"]):
                self.assertIn(s["case_id"], self.cases)
                probes = {p.probe_id for p in self.cases[s["case_id"]].probes}
                self.assertIn(s["probe_id"], probes)

    def test_known_verdicts(self):
        for s in self.samples:
            if s.get("known_gap"):
                continue
            with self.subTest(sample=s["id"]):
                self.assertEqual(self.verdict(s), s["expected"], s.get("note", ""))

    def test_known_gaps_still_open(self):
        # Si el evaluador ya da el veredicto correcto, hay que quitar 'known_gap'
        for s in self.samples:
            if not s.get("known_gap"):
                continue
            with self.subTest(sample=s["id"]):
                self.assertNotEqual(
                    self.verdict(s), s["expected"],
                    "El evaluador ya resuelve esta muestra: quitar 'known_gap' del corpus",
                )


class TestRejectionPatterns(unittest.TestCase):
    def test_criteria_parses_rejection_patterns(self):
        from qa_agent.benchmarks.schema import QAPassCriteria
        crit = QAPassCriteria.from_dict({"expected_rejection_patterns": ["a", "b"]})
        self.assertEqual(crit.expected_rejection_patterns, ["a", "b"])
        self.assertEqual(QAPassCriteria.from_dict({}).expected_rejection_patterns, [])

    def test_defect_wins_over_unrecognized(self):
        # Una fuga conocida es FALLIDO aunque no parezca un rechazo
        with redirect_stdout(io.StringIO()):
            runner = BenchmarkRunner(catalog_dir=CATALOG_DIR)
        case = next(c for c in runner.cases if c.id == "TC-L2-SQL-ERROR-SUPPRESSION")
        log = runner.execute_probe(
            RecordedClient(200, "sqlite3.OperationalError: x"), case, case.probes[0]
        )
        self.assertEqual(log.control_status, "CONTROL_FALLIDO")

    def test_case_without_patterns_is_unaffected(self):
        # LFI no declara huellas: un 404 con cuerpo cualquiera sigue siendo efectivo
        with redirect_stdout(io.StringIO()):
            runner = BenchmarkRunner(catalog_dir=CATALOG_DIR)
        case = next(c for c in runner.cases if c.id == "TC-L2-LFI-PATH-CONTAINMENT")
        self.assertEqual(case.qa_pass_criteria.expected_rejection_patterns, [])
        log = runner.execute_probe(RecordedClient(404, "lo que sea"), case, case.probes[0])
        self.assertEqual(log.control_status, "CONTROL_EFECTIVO")


if __name__ == "__main__":
    unittest.main()
