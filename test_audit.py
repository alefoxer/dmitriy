import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import pandas as pd
import requests

import audit


class FileAudit(unittest.TestCase):
    def setUp(self):
        self.cfg = audit.read_json(audit.BASE / "settings.example.json")
        self.files, self.alerts = audit.load_files(audit.BASE / self.cfg["events"])
        self.checks = audit.reputation(self.files, self.cfg, offline=True)

    def test_receivers(self):
        rows = audit.analyze(self.files, self.alerts, self.checks, self.cfg)
        self.assertEqual(len(rows), 5)
        self.assertEqual((rows[0]["copies"], rows[0]["receivers"]), (6, 4))
        self.assertEqual(rows[0]["cve"], "CVE-2021-44228")
        self.assertEqual(rows[0]["risk_score"], 80)
        self.assertNotIn("schedule.txt", [r["file"] for r in rows])

    def test_different_extensions(self):
        rows = audit.analyze(self.files, {}, {}, self.cfg)
        item = next(row for row in rows if "list.csv" in row["file"])
        self.assertEqual(item["risk_score"], 30)
        self.assertEqual(item["reason"], "Разные расширения")

    def test_higher_threshold(self):
        self.cfg["min_receivers"] = 5
        rows = audit.analyze(self.files, self.alerts, {}, self.cfg)
        self.assertEqual(len(rows), 4)

    def test_levels(self):
        for hosts, change, severity, hits, score, level in [
            (3, False, 0, 0, 15, "низкий"),
            (4, False, 0, 0, 20, "средний"),
            (3, False, 7.5, 0, 45, "высокий"),
            (2, True, 10, 0, 70, "критический"),
            (8, True, 10, 12, 100, "критический")
        ]:
            self.assertEqual(audit.risk(hosts, change, severity, hits, self.cfg["levels"]),
                             (score, level))

    @patch("audit.requests.get")
    def test_one_request_for_repeated_file(self, get):
        digest = self.files.iloc[0]["sha256"]
        self.cfg.update(vt_key="test", hashes=[digest])
        get.return_value.status_code = 200
        get.return_value.json.return_value = {"data": {"id": digest,
            "attributes": {"last_analysis_stats": {"malicious": 2}}}}
        checks = audit.reputation(self.files, self.cfg, offline=False)
        self.assertEqual(get.call_count, 1)
        self.assertEqual(checks[digest], (2, "API"))
        rows = audit.analyze(self.files, self.alerts, checks, self.cfg)
        self.assertEqual(rows[0]["risk_score"], 96)

    @patch("audit.requests.get")
    def test_quota(self, get):
        self.cfg["vt_key"] = "test"
        get.return_value.status_code = 429
        with self.assertLogs("audit", "WARNING"):
            checks = audit.reputation(self.files, self.cfg, False)
        self.assertEqual(get.call_count, 1)
        self.assertIn("429", next(iter(checks.values()))[1])
        self.assertEqual(len(audit.analyze(self.files, self.alerts, checks, self.cfg)), 5)

    @patch("audit.requests.get")
    def test_network_errors(self, get):
        get.side_effect = [requests.Timeout(), requests.ConnectionError()]
        for error in ["Тайм-аут", "Ошибка сети"]:
            self.assertEqual(audit.lookup("a" * 64, self.cfg), (None, error))

    def test_incomplete_log(self):
        with tempfile.TemporaryDirectory() as folder, self.assertLogs("audit", "WARNING"):
            path = Path(folder) / "sample"
            first = (audit.BASE / self.cfg["events"]).read_bytes().splitlines()[1]
            path.write_bytes(b"\xff\n{\n" + first)
            files, _ = audit.load_files(path)
            self.assertEqual(len(files), 1)

    def test_missing_log_and_empty_report(self):
        with tempfile.TemporaryDirectory() as folder, self.assertLogs("audit", "WARNING"):
            files, alerts = audit.load_files(Path(folder) / "missing")
            checks = audit.reputation(files, self.cfg, offline=True)
            self.assertEqual(len(checks), 4)
            rows = audit.analyze(files, alerts, checks, self.cfg)
            audit.export(rows, Path(folder))
            self.assertTrue(pd.read_csv(Path(folder) / "audit.csv", sep=";").empty)
            for name in ("risk.png", "transfers.png"):
                self.assertGreater((Path(folder) / name).stat().st_size, 1000)

    @patch("builtins.print")
    @patch("audit.requests.post")
    def test_reactions(self, post, printer):
        rows = audit.analyze(self.files, self.alerts, self.checks, self.cfg)
        actions = {r["risk_level"]: audit.react(r, self.cfg, False) for r in rows}
        self.assertEqual(actions["низкий"], "Журнал")
        self.assertIn("Предупреждение", actions["средний"])
        self.assertIn("Telegram", actions["высокий"])
        self.assertIn("Блокировка", actions["критический"])
        post.assert_not_called()


if __name__ == "__main__":
    unittest.main()
