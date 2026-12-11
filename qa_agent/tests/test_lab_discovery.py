import json
import os
import sqlite3
import tempfile
import unittest
from unittest import mock

from qa_agent.recon import lab_discovery as ld

COMPOSE_OK = """
networks:
  lab:
    ipam:
      config:
        - subnet: 10.10.10.0/24
services:
  victim:
    networks:
      lab:
        ipv4_address: 10.10.10.5
  attacker:
    networks:
      lab:
        ipv4_address: 10.10.10.100
"""


def _write(dirpath, name, text):
    path = os.path.join(dirpath, name)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    return path


class TestScope(unittest.TestCase):
    def test_read_compose_ok_and_rejections(self):
        with tempfile.TemporaryDirectory() as d:
            scope = ld.read_compose(_write(d, "ok.yml", COMPOSE_OK))
            self.assertEqual(scope["declared_hosts"], ["10.10.10.5", "10.10.10.100"])
            bad_subnet = COMPOSE_OK.replace("10.10.10.0/24", "192.168.1.0/24")
            bad_ip = COMPOSE_OK.replace("10.10.10.100", "8.8.8.8")
            for text in (bad_subnet, bad_ip, "services: {}"):
                with self.subTest(text=text[:40]), self.assertRaises(ld.ScopeError):
                    ld.read_compose(_write(d, "x.yml", text))
            with self.assertRaises(ld.ScopeError):
                ld.read_compose(os.path.join(d, "no-existe.yml"))

    def test_assert_in_scope(self):
        hosts = ["10.10.10.5", "10.10.10.100"]
        ld.assert_in_scope("10.10.10.5", hosts)
        for ip in ("8.8.8.8", "10.10.11.5", "10.10.10.7"):
            with self.subTest(ip=ip), self.assertRaises(ld.ScopeError):
                ld.assert_in_scope(ip, hosts)

    def test_check_environment(self):
        ok = ld.check_environment(lambda: "10.10.10.1", lambda t: "10.10.10.5")
        self.assertEqual(ok, {"gateway": "10.10.10.1", "local_ip": "10.10.10.5"})
        cases = [
            (lambda: None, lambda t: "10.10.10.5"),
            (lambda: "192.168.1.1", lambda t: "10.10.10.5"),
            (lambda: "10.10.10.1", lambda t: "192.168.1.9"),
            (lambda: "10.10.10.1", lambda t: None),
        ]
        for gw, ip in cases:
            with self.assertRaises(ld.ScopeError):
                ld.check_environment(gw, ip)

    def test_gateway_parser(self):
        with tempfile.TemporaryDirectory() as d:
            route = _write(d, "route", "Iface\tDestination\tGateway\neth0\t00000000\t010A0A0A\n")
            self.assertEqual(ld.default_gateway_linux(route), "10.10.10.1")
            self.assertIsNone(ld.default_gateway_linux(os.path.join(d, "nada")))


class TestCollectors(unittest.TestCase):
    def test_mask_env(self):
        masked = ld.mask_env({"PATH": "/bin", "DB_PASSWORD": "x", "API_TOKEN": "y", "SECRET_KEY": "z"})
        self.assertEqual(masked["PATH"], "/bin")
        for k in ("DB_PASSWORD", "API_TOKEN", "SECRET_KEY"):
            self.assertEqual(masked[k], "***")

    def test_connections_marks_scope(self):
        header = "  sl  local_address rem_address   st\n"
        # local 10.10.10.5:80, remoto 10.10.10.100:8888 ESTABLISHED; remoto 8.8.8.8:443; LISTEN 0.0.0.0
        rows = (
            "   0: 050A0A0A:0050 6400 0A0A:22B8 01\n".replace("6400 0A0A", "640A0A0A")
            + "   1: 050A0A0A:0050 08080808:01BB 01\n"
            + "   2: 00000000:0050 00000000:0000 0A\n"
        )
        with tempfile.TemporaryDirectory() as d:
            conns = ld.collect_connections(_write(d, "tcp", header + rows))
        self.assertEqual(conns[0]["remote"], "10.10.10.100:8888")
        self.assertTrue(conns[0]["remote_in_scope"])
        self.assertEqual(conns[1]["remote"], "8.8.8.8:443")
        self.assertFalse(conns[1]["remote_in_scope"])
        self.assertEqual(conns[2]["state"], "LISTEN")
        self.assertTrue(conns[2]["remote_in_scope"])

    def test_neighbors_only_declared_ports(self):
        calls = []

        def fake(host, port, timeout):
            calls.append((host, port))
            return port == 80

        res = ld.probe_neighbors(["10.10.10.5", "10.10.10.100"], fake)
        self.assertEqual(calls, [("10.10.10.5", 80), ("10.10.10.5", 8888),
                                 ("10.10.10.100", 80), ("10.10.10.100", 8888)])
        self.assertEqual(res[0]["role"], "victim")
        self.assertEqual(res[1]["ports"], {"80": True, "8888": False})

    def test_neighbors_blocks_out_of_scope(self):
        calls = []
        with self.assertRaises(ld.ScopeError):
            ld.probe_neighbors(["8.8.8.8"], lambda *a: calls.append(a) or True)
        self.assertEqual(calls, [])

    def test_datastores_counts_without_content(self):
        with tempfile.TemporaryDirectory() as d:
            db = os.path.join(d, "users.db")
            conn = sqlite3.connect(db)
            conn.execute("CREATE TABLE users (id INTEGER, password TEXT)")
            conn.executemany("INSERT INTO users VALUES (?, ?)", [(1, "a"), (2, "b")])
            conn.execute("CREATE TABLE notas (x TEXT)")
            conn.commit()
            conn.close()
            res = ld.collect_datastores((db, os.path.join(d, "no-existe.db")))
        self.assertEqual(len(res), 1)
        self.assertEqual(res[0]["tables"], {"notas": 0, "users": 2})
        self.assertNotIn("password", json.dumps(res).replace('"users"', ""))

    def test_datastore_is_read_only(self):
        with tempfile.TemporaryDirectory() as d:
            db = os.path.join(d, "u.db")
            conn = sqlite3.connect(db)
            conn.execute("CREATE TABLE t (x)")
            conn.commit()
            conn.close()
            before = os.path.getmtime(db)
            ld.collect_datastores((db,))
            self.assertEqual(os.path.getmtime(db), before)

    def test_collect_isolates_failures(self):
        scope = {"declared_hosts": ["10.10.10.5"]}
        with mock.patch.object(ld, "collect_connections", side_effect=OSError("sin /proc")), \
                mock.patch.object(ld, "_tcp_connect", return_value=False), \
                mock.patch.object(ld, "collect_datastores", return_value=[]):
            out = ld.collect(scope)
        self.assertEqual(out["active_connections"], [])
        self.assertTrue(any("active_connections" in e for e in out["errors"]))
        self.assertEqual(out["neighbors"][0]["ip"], "10.10.10.5")

    def test_out_of_scope_hits_reported(self):
        conns = [{"local": "a", "remote": "8.8.8.8:443", "state": "ESTABLISHED", "remote_in_scope": False}]
        with mock.patch.object(ld, "collect_connections", return_value=conns), \
                mock.patch.object(ld, "_tcp_connect", return_value=False), \
                mock.patch.object(ld, "collect_datastores", return_value=[]):
            out = ld.collect({"declared_hosts": ["10.10.10.5"]})
        self.assertEqual(out["out_of_scope_hits"], conns)


class TestCli(unittest.TestCase):
    def test_aborts_outside_lab_without_touching_network(self):
        with tempfile.TemporaryDirectory() as d:
            compose = _write(d, "c.yml", COMPOSE_OK)
            out = os.path.join(d, "r.json")
            with mock.patch.object(ld, "default_gateway_linux", return_value=None), \
                    mock.patch.object(ld, "_tcp_connect") as tcp:
                code = ld.main(["--json", out, "--compose", compose])
            self.assertEqual(code, ld.EXIT_SCOPE)
            tcp.assert_not_called()
            self.assertFalse(os.path.exists(out))

    def test_writes_full_report_in_lab(self):
        with tempfile.TemporaryDirectory() as d:
            compose = _write(d, "c.yml", COMPOSE_OK)
            out = os.path.join(d, "r.json")
            with mock.patch.object(ld, "default_gateway_linux", return_value="10.10.10.1"), \
                    mock.patch.object(ld, "local_ip_toward", return_value="10.10.10.5"), \
                    mock.patch.object(ld, "collect_connections", return_value=[]), \
                    mock.patch.object(ld, "_tcp_connect", return_value=True), \
                    mock.patch.object(ld, "collect_datastores", return_value=[]):
                code = ld.main(["--json", out, "--compose", compose])
            self.assertEqual(code, ld.EXIT_OK)
            with open(out, encoding="utf-8") as f:
                report = json.load(f)
        for key in ("scope", "environment", "collected_at", "host_context", "active_connections",
                    "neighbors", "datastores", "out_of_scope_hits", "errors"):
            self.assertIn(key, report)
        self.assertEqual(len(report["neighbors"]), 2)


if __name__ == "__main__":
    unittest.main()
