import csv
import json
import tempfile
import unittest
import xml.etree.ElementTree as ET
from datetime import timedelta
from pathlib import Path

import shift
from reports import csv_cell, export


class ShiftTests(unittest.TestCase):
    def setUp(self):
        self.data = shift.read_exports(shift.ROOT)

    def result(self):
        return shift.analyze(self.data)

    def priorities(self):
        return [c["priority"] for c in self.result()["cases"]]

    def test_expected_findings(self):
        self.assertEqual(self.priorities(), ["P1", "P2", "P2", "P3"])
        p1 = self.result()["cases"][0]
        self.assertEqual(p1["asset"], "web-01")
        self.assertEqual(p1["evidence"], ["W-1797842820.001", "V-1", "MISP-801"])

    def test_out_of_order_and_duplicate(self):
        before = self.result()
        self.data["alerts"].reverse()
        self.assertEqual(before, self.result())
        self.assertEqual(before["duplicates"], 1)

    def test_conflicting_duplicate_fails(self):
        self.data["alerts"][2]["rule"]["level"] = 2
        with self.assertRaises(ValueError):
            self.result()

    def test_blocked_peer_is_separate(self):
        last = self.result()["cases"][-1]
        self.assertEqual(last["asset"], "api-02")
        self.assertEqual(last["evidence"], ["F-1", "MISP-801"])
        self.assertEqual(last["priority"], "P3")

    def test_fim_from_other_host_cannot_escalate(self):
        for i in (0, 2):
            self.data["alerts"][i]["agent"] = {"id": "004", "name": "win-01"}
        self.assertNotIn("P1", self.priorities())

    def test_boundary_and_reversed_time(self):
        end = shift.utc("2026-12-21T08:49:20Z")
        for seconds, expected in [(600, True), (601, False), (-1, False)]:
            for i in (0, 2):
                self.data["alerts"][i]["timestamp"] = (end - timedelta(seconds=seconds)).isoformat()
            self.assertEqual("P1" in self.priorities(), expected)

    def test_rejected_flow_never_creates_urgent_case(self):
        self.data["flows"][0] = self.data["flows"][0].replace("ACCEPT", "REJECT")
        self.assertNotIn("P1", self.priorities())
        self.assertEqual(self.priorities().count("P3"), 2)

    def test_indicator_scope(self):
        self.assertEqual(self.result()["windows"]["1d"]["matches"], 2)
        self.data["misp"]["Event"]["Attribute"][0]["type"] = "ip-src"
        self.assertEqual(self.result()["windows"]["1d"]["matches"], 0)

    def test_disabled_or_deleted_intel_ignored(self):
        self.data["misp"]["Event"]["Attribute"][0]["to_ids"] = False
        self.assertEqual(self.result()["windows"]["1d"]["matches"], 0)
        self.assertNotIn("P1", self.priorities())

    def test_inbound_indicator_matches_source(self):
        self.data["flows"][2] = self.data["flows"][2].replace(
            "10.20.1.20 192.0.2.16", "192.0.2.16 10.20.1.20")
        self.assertEqual(self.result()["windows"]["1d"]["matches"], 3)

    def test_quiet_agent_is_healthy(self):
        r = self.result()
        self.assertFalse(any(e["host"] == "win-01" for e in r["timeline"]))
        self.assertEqual(r["health"]["win-01"], "healthy")
        self.assertIn("28 min", r["health"]["api-02"])

    def test_missing_and_stale_agents(self):
        snapshot = self.data["agents"]["data"]
        snapshot["affected_items"].pop()
        snapshot["total_affected_items"] = 3
        snapshot["affected_items"][0]["lastKeepAlive"] = "2026-12-21T08:44:59Z"
        health = self.result()["health"]
        self.assertIn("missing", health["win-01"])
        self.assertNotEqual(health["web-01"], "healthy")

    def test_paginated_agent_export_rejected(self):
        self.data["agents"]["data"]["total_affected_items"] = 6
        with self.assertRaises(ValueError):
            self.result()

    def test_timestamps_need_zones(self):
        with self.assertRaises(ValueError):
            shift.utc("2026-12-21T09:00:00")
        self.assertEqual(shift.utc("2026-12-21T14:00:00+05:00"), shift.utc("2026-12-21T09:00:00Z"))

    def test_future_observations_rejected(self):
        self.data["alerts"][1]["timestamp"] = "2026-12-22T10:00:00Z"
        with self.assertRaises(ValueError):
            self.result()

    def test_flow_logging_gap(self):
        self.data["flows"][0] = ("2 000000000000 eni-00000000000000001 - - - - - - - "
                                 "1797842940 1797842960 - SKIPDATA")
        self.assertTrue(any("coverage gap" in x["finding"] for x in self.result()["cases"]))
        self.data["flows"][0] = self.data["flows"][0].replace("SKIPDATA", "NODATA")
        self.assertFalse(any("coverage gap" in x["finding"] for x in self.result()["cases"]))

    def test_interface_mismatch(self):
        self.data["flows"][0] = self.data["flows"][0].replace("10.20.1.10", "10.20.1.20")
        with self.assertRaises(ValueError):
            self.result()

    def test_malformed_row(self):
        self.data["flows"].append("2 bad record")
        with self.assertRaises(ValueError):
            self.result()

    def test_reporting_windows(self):
        self.assertEqual([v["records"] for v in self.result()["windows"].values()], [8, 9, 10])

    def test_spreadsheet_text(self):
        self.assertTrue(csv_cell(" =1+1").startswith("'"))

    def test_artifact_consistency(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            export(self.result(), folder)
            ET.parse(folder / "overview.svg")
            with (folder / "tickets.csv").open(encoding="utf-8") as f:
                rows = list(csv.DictReader(f))
            self.assertEqual([x["priority"] for x in rows], self.priorities())
            self.assertEqual(json.loads((folder / "summary.json").read_text()), self.result())
            self.assertIn("SOC-004", (folder / "HANDOVER.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
