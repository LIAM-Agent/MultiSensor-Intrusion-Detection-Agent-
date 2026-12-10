"""Vérifier le traitement expérimental des diagnostics sans changer l'horloge."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from config import Settings
from evaluate_day9 import graph_for, inventory
from main import run_source
from sensors.readers import Source


class Day9Tests(unittest.TestCase):
    def test_checksum_exclusion_preserves_observations_and_abstentions(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "eve.json"
            base = dict(timestamp="2017-07-05T13:42:43+00:00", event_type="alert", flow_id=123,
                        src_ip="192.0.2.1", dest_ip="192.0.2.2", src_port=12345, dest_port=443, proto="TCP")
            events = [
                {**base, "alert": {"signature": "SURICATA TCPv4 invalid checksum", "gid": 1, "severity": 3}},
                {**base, "alert": {"signature": "Signal de test", "gid": 1, "severity": 2}},
            ]
            path.write_text("".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")
            source = Source("suricata", path, "fixture")
            classes = inventory(source)
            observed = []
            timings = {}
            baseline = run_source(graph_for(classes, False), Settings.from_env(), source)
            filtered = run_source(graph_for(classes, True, timings), Settings.from_env(), source,
                                  observe_batch=observed.extend)
            self.assertEqual(len(observed), 2)
            self.assertEqual(filtered["abstentions"], baseline["abstentions"])
            self.assertEqual((baseline["native_alerts"], filtered["native_alerts"]), (2, 1))
            self.assertEqual(filtered["predictions"], 0)
            self.assertEqual(set(timings), {"collect", "detect", "correlate", "report_soc"})
