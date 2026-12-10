"""Fixtures logicielles synthétiques. Aucun rejeu sur capteurs réels."""

import hashlib
import json
import struct
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from config import Settings
from pcap_excerpt_day6 import extract
from sensor_day6 import input_logs, run


class DaySixTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        (self.root / "zeek").mkdir()
        (self.root / "suricata").mkdir()
        self.settings = Settings(self.root, self.root, 60)
        self.zeek = {"ts": 1764493200.000001, "uid": "fixture-uid", "duration": 2,
                     "id.orig_h": "192.0.2.1", "id.orig_p": 12345,
                     "id.resp_h": "192.0.2.2", "id.resp_p": 443, "proto": "tcp",
                     "orig_pkts": 4, "resp_pkts": 2}
        self.eve = {"event_type": "alert", "timestamp": "2025-11-30T09:00:01.000001Z",
                    "flow_id": 42, "src_ip": "192.0.2.1", "src_port": 12345,
                    "dest_ip": "192.0.2.2", "dest_port": 443, "proto": "TCP",
                    "alert": {"signature": "Fixture synthétique", "severity": 2}}

    def write_logs(self, zeek, eve):
        manifest = {"capture_sha256": "a" * 64, "logs": {}}
        for name, rows in (("zeek/conn.log", zeek), ("suricata/eve.json", eve)):
            data = ("\n".join(json.dumps(row) for row in rows) + "\n").encode()
            (self.root / name).write_bytes(data)
            manifest["logs"][name] = hashlib.sha256(data).hexdigest()
        (self.root / "replay.json").write_text(json.dumps(manifest), encoding="utf-8")

    def pipeline(self):
        output = self.root / "out"
        result = run(self.root, output, self.settings)
        incidents = json.loads((output / "incidents.json").read_text(encoding="utf-8"))["incidents"]
        return result, incidents

    def test_matching_zeek_is_context_without_alert_vote(self):
        flow = dict(self.eve, event_type="flow", flow={
            "start": "2025-11-30T09:00:00.000001Z", "end": "2025-11-30T09:00:02.000001Z",
            "pkts_toserver": 4, "pkts_toclient": 3,
        })
        self.write_logs([self.zeek], [self.eve, flow])
        result, [incident] = self.pipeline()
        self.assertEqual(result["zeek"]["native_alerts"], 0)
        self.assertEqual(result["suricata"]["native_alerts"], 1)
        self.assertEqual(result["suricata"]["multi_sensor_incidents"], 1)
        self.assertEqual(result["suricata"]["abstentions"], 2)
        self.assertEqual(incident["alert_count"], 1)
        self.assertEqual(incident["timestamp_start"], self.eve["timestamp"].replace("Z", "+00:00"))
        self.assertEqual(incident["priority"], "medium")
        self.assertEqual(incident["sensors"], ["suricata", "zeek"])
        self.assertEqual(incident["evidence"][1]["signals"], [])
        self.assertEqual(incident["evidence"][1]["event"]["provenance"]["native_id"], "fixture-uid")
        fields = result["context_and_feature_comparison"]
        self.assertEqual(fields["forward_packets_equal"], 1)
        self.assertEqual(fields["backward_packets_different"], 1)

    def test_ambiguous_zeek_candidates_do_not_attach(self):
        self.write_logs([self.zeek, dict(self.zeek, uid="other")], [self.eve])
        result, [incident] = self.pipeline()
        self.assertEqual(result["suricata"]["multi_sensor_incidents"], 0)
        self.assertEqual(result["context_and_feature_comparison"]["alerts_ambiguous_context"], 1)
        self.assertEqual(incident["sensors"], ["suricata"])

    def test_different_time_or_port_leaves_suricata_alert(self):
        self.write_logs([dict(self.zeek, duration=.1), dict(self.zeek, **{"id.resp_p": 8443})], [self.eve])
        result, [incident] = self.pipeline()
        self.assertEqual(result["context_and_feature_comparison"]["alerts_without_context"], 1)
        self.assertEqual(incident["alert_count"], 1)

    def test_changed_log_is_rejected_by_manifest(self):
        self.write_logs([self.zeek], [self.eve])
        (self.root / "zeek/conn.log").write_text("wrong", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Empreinte du journal"):
            input_logs(self.root)

    def test_capacity_requires_positive_value(self):
        with self.assertRaisesRegex(ValueError, "CORRELATION_MAX_GROUPS"):
            replace(self.settings, correlation_max_groups=0)

    def test_temporal_extraction_keeps_raw_records_and_excludes_right_edge(self):
        source = self.root / "original.pcap"
        target = self.root / "window.pcap"
        header = bytes.fromhex("4d3cb2a1") + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1)
        original_records = [
            struct.pack("<IIII", second, 7, 1, 1) + payload
            for second, payload in [(10, b"a"), (12, b"b"), (11, b"c")]
        ]
        original = header + b"".join(original_records)
        source.write_bytes(original)
        result = extract(source, target, duration_seconds=2)
        self.assertEqual(source.read_bytes(), original)
        self.assertEqual(target.read_bytes(), header + original_records[0] + original_records[2])
        self.assertEqual(result["source_adjacent_inversions"], 1)
        self.assertEqual(result["source_sha256"], hashlib.sha256(original).hexdigest())
        self.assertEqual(result["excerpt_packets"], 2)
        self.assertTrue(result["window_start_inclusive_utc"].endswith(".000000007Z"))
        with self.assertRaises(FileExistsError):
            extract(source, target, duration_seconds=2)

    def test_pcapng_content_is_detected_even_with_pcap_extension(self):
        source = self.root / "original.pcap"
        target = self.root / "window.pcapng"

        def block(kind, body):
            length = 12 + len(body)
            return struct.pack("<II", kind, length) + body + struct.pack("<I", length)

        section = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
        interface = block(1, struct.pack("<HHI", 1, 0, 65535))
        first = block(6, struct.pack("<IIIII", 0, 0, 10_000_001, 1, 1) + b"a\0\0\0")
        excluded = block(6, struct.pack("<IIIII", 0, 0, 12_000_001, 1, 1) + b"b\0\0\0")
        source.write_bytes(section + interface + first + excluded)
        result = extract(source, target, duration_seconds=2)
        self.assertEqual(result["format"], "pcapng")
        self.assertEqual(result["source_packets"], 2)
        self.assertEqual(result["excerpt_packets"], 1)
        self.assertEqual(target.read_bytes(), section + interface + first)
