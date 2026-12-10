"""Fixtures synthétiques pour les parseurs et vérifications des artefacts réels."""

import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from agents.detector import model_pair
from config import PROJECT_ROOT, Settings
from main import run_source
from orchestration.graph import build_graph
from sensors.ml_features import FEATURE_ORDER, assess
from sensors.normalize import normalize
from sensors.readers import Source, records

CIC_HEADER = ("Flow ID,Timestamp,Flow Duration,Total Fwd Packets,Total Backward Packets,"
              "Flow Packets/s,Label\n")
CIC_LINE = "test-flow,07/07/2017 13:24,1000000,2,3,,BENIGN\n"
ZEEK_ROW = {
    "ts": 1600000000.125, "uid": "test-uid", "id.orig_h": "192.0.2.1",
    "id.resp_h": "2001:db8::2", "id.orig_p": 1234, "id.resp_p": 80,
    "proto": "tcp", "duration": 0.25, "orig_pkts": 2, "resp_pkts": 3,
    "orig_bytes": 0, "resp_bytes": 40,
}
SURICATA_FLOW = {
    "event_type": "flow", "flow_id": 18446744073709551615,
    "timestamp": "2026-12-07T09:00:01.000000+0100",
    "src_ip": "192.0.2.1", "dest_ip": "192.0.2.2",
    "flow": {"start": "2026-12-07T09:00:00.000000+0100",
             "end": "2026-12-07T09:00:00.250000+0100",
             "pkts_toserver": 2, "pkts_toclient": 3},
}
SURICATA_ALERT = {
    "event_type": "alert", "flow_id": SURICATA_FLOW["flow_id"],
    "timestamp": "2026-12-07T09:00:01.000000+0100",
    "alert": {"signature": "Fixture synthétique", "severity": 2},
}


class DayFourTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def source(self, sensor, text, name="sample.txt"):
        path = self.root / name
        path.write_text(text, encoding="utf-8")
        return Source(sensor, path, "fixture")

    def events(self, source):
        return [normalize(record) for record in records(source)]

    def test_csv_provenance_precision_and_missing_values(self):
        source = self.source("cicids2017", CIC_HEADER + CIC_LINE)
        [(event, issue)] = self.events(source)
        self.assertIsNone(issue)
        self.assertEqual((event.provenance.line, event.provenance.source_row), (2, 0))
        self.assertEqual(event.provenance.native_id, "test-flow")
        self.assertEqual(event.timestamp_precision, "minute")
        self.assertIsNone(event.timestamp_start.tzinfo)
        self.assertIsNone(event.source_ip)
        self.assertIsNone(event.timestamp_end)
        self.assertEqual(assess(event, 4).values, (1_000_000, 2, 3, 5))
        self.assertEqual(assess(event, 10).status, "insufficient")
        self.assertIn("computed:flow_packets_s", event.data_quality)

    def test_csv_invalid_record_does_not_stop_the_next_line(self):
        source = self.source("cicids2017", CIC_HEADER + '"invalid\n' + CIC_LINE)
        first, second = self.events(source)
        self.assertEqual(first, (None, "invalid_csv_record"))
        self.assertEqual(second[0].provenance.line, 3)

    def test_bad_timestamp_and_zero_duration(self):
        text = CIC_LINE.replace("07/07/2017 13:24", "bad").replace("1000000", "0")
        [(event, _)] = self.events(self.source("cicids2017", CIC_HEADER + text))
        self.assertIsNone(event.timestamp_start)
        self.assertIsNone(event.timestamp_precision)
        self.assertNotIn("flow_packets_s", event.features)
        self.assertIn("invalid:timestamp", event.data_quality)
        self.assertEqual(assess(event, 4).reason, "zero_flow_duration")

    def test_nonfinite_values_do_not_become_zero(self):
        text = CIC_LINE.replace("1000000,2", "1000000,Infinity")
        [(event, _)] = self.events(self.source("cicids2017", CIC_HEADER + text))
        self.assertIsNone(event.forward_packets)
        self.assertNotIn("total_fwd_packets", event.features)
        self.assertEqual(assess(event, 4).status, "insufficient")

    def test_out_of_range_feature_abstains_without_blocking_other_predictions(self):
        extreme = CIC_LINE.replace("1000000,2,3,,", "1000000,2,3,1e300,")
        source = self.source("cicids2017", CIC_HEADER + extreme + CIC_LINE)
        state = build_graph().invoke({"records": list(records(source)), "model_family": 4})
        self.assertEqual(state["abstentions"][0].reason, "missing_or_invalid_features:flow_packets_s")
        self.assertEqual(len(state["predictions"]), 2)

    def test_zeek_tsv_metadata_and_conversion(self):
        text = ("#separator \\x09\n#empty_field\tEMPTY\n#unset_field\tUNSET\n#path\tconn\n"
                "#fields\tts\tuid\tduration\torig_pkts\tresp_pkts\torig_bytes\n"
                "#types\ttime\tstring\tinterval\tcount\tcount\tcount\n"
                "1600000000.000001\ttest-uid\t0.25\t2\t3\tUNSET\n")
        [(event, _)] = self.events(self.source("zeek", text))
        self.assertEqual(event.timestamp_start.microsecond, 1)
        self.assertEqual(event.timestamp_precision, "fractional_second_6")
        self.assertEqual(event.flow_duration_us, 250000)
        self.assertIsNone(event.forward_bytes)
        self.assertEqual(assess(event, 4).status, "potential")
        self.assertEqual(assess(event, 10).status, "unvalidated")

    def test_zeek_json_preserves_endpoints_and_zero_counter(self):
        [(event, _)] = self.events(self.source("zeek", json.dumps(ZEEK_ROW)))
        self.assertEqual(event.destination_ip, "2001:db8::2")
        self.assertEqual(event.source_port, 1234)
        self.assertEqual(event.forward_bytes, 0)
        self.assertEqual(event.flow_duration_us, 250000)
        self.assertEqual(event.provenance.native_id, "test-uid")

    def test_suricata_jsonl_preserves_native_flow_id_and_alert(self):
        text = "\n".join((json.dumps(SURICATA_FLOW), "{broken", json.dumps(SURICATA_ALERT)))
        flow, bad, alert = self.events(self.source("suricata", text))
        self.assertEqual(bad, (None, "invalid_json"))
        self.assertEqual(flow[0].flow_duration_us, 250000)
        self.assertEqual(flow[0].timestamp_start.hour, 8)
        self.assertEqual(flow[0].provenance.native_id, alert[0].provenance.native_id)
        self.assertNotEqual(flow[0].event_id, alert[0].event_id)
        self.assertEqual((alert[0].signature, alert[0].severity), ("Fixture synthétique", 2))
        self.assertIsNone(alert[0].timestamp_start)
        self.assertIsNotNone(alert[0].observed_at)

    def test_graph_keeps_native_alert_on_abstention(self):
        source = self.source("suricata", json.dumps(SURICATA_ALERT))
        graph = build_graph()
        with patch("agents.detector.model_pair") as load:
            state = graph.invoke({"records": list(records(source))})
        load.assert_not_called()
        event = state["flows"][0]
        self.assertEqual(state["records"], [])
        self.assertEqual(state["alerts"][0].event_id, event.event_id)
        self.assertIsNone(state["alerts"][0].model)
        self.assertEqual(state["abstentions"][0].reason, "native_alert_without_ml_inference")
        self.assertEqual(state["predictions"], [])
        self.assertEqual(state["incidents"][0].event_ids, (event.event_id,))
        self.assertEqual(state["report"][0].payload["validation_status"], "unverified")

    def test_model_pair_predictions_and_labels_ignored(self):
        graph = build_graph()
        source = self.source("cicids2017", CIC_HEADER + CIC_LINE)
        first = list(records(source))
        alternative = self.source("cicids2017", CIC_HEADER + CIC_LINE.replace("BENIGN", "ATTACK"))
        second = list(records(alternative))
        self.assertEqual(first, second)
        self.assertNotIn("label", first[0].value)
        state = graph.invoke({"records": first, "model_family": 4})
        repeated = graph.invoke({"records": second, "model_family": 4})
        for before, after in zip(state["predictions"], repeated["predictions"], strict=True):
            self.assertEqual((before.event_id, before.model, before.score_name, before.threshold, before.decision),
                             (after.event_id, after.model, after.score_name, after.threshold, after.decision))
            self.assertAlmostEqual(before.score, after.score, places=14)
        self.assertEqual(state["compatible_count"], 1)
        self.assertEqual([score.model for score in state["predictions"]], ["rf_4", "if_4"])
        self.assertEqual([score.score_name for score in state["predictions"]],
                         ["random_forest_score", "anomaly_score"])
        folder = (PROJECT_ROOT / "models" / "jour3").resolve()
        pair = model_pair(folder, 4)
        self.assertIs(pair, model_pair(folder, 4))
        for output, predictor in zip(state["predictions"], pair, strict=True):
            self.assertEqual(predictor.features, FEATURE_ORDER[4])
            self.assertEqual(output.threshold, predictor.threshold)
            self.assertEqual(output.decision, int(output.score >= output.threshold))
            self.assertEqual(output.event_id, state["flows"][0].event_id)

    def test_metadata_association_checks_capture_and_original_flow(self):
        source = self.source("cicids2017", CIC_HEADER + CIC_LINE)
        record = next(records(source))
        original, _ = normalize(record)
        candidate = original.timestamp_start.replace(hour=14)
        metadata = dict(capture="fixture", source_row=0, flow_id="test-flow",
                        timestamp="07/07/2017 13:24", timestamp_local_candidate=candidate)
        matched, _ = normalize(replace(record, metadata=metadata, metadata_path="fixture.parquet"))
        self.assertEqual(matched.timestamp_start, candidate)
        self.assertEqual(matched.timestamp_precision, "minute")
        self.assertEqual(matched.provenance.metadata_path, "fixture.parquet")
        wrong = dict(metadata, flow_id="different")
        unmatched, _ = normalize(replace(record, metadata=wrong))
        self.assertEqual(unmatched.timestamp_start, original.timestamp_start)
        self.assertIn("day2_metadata_mismatch", unmatched.data_quality)

    def test_batches_and_read_errors(self):
        settings = Settings.from_env()
        source = self.source("cicids2017", CIC_HEADER + CIC_LINE * 3)
        summary = run_source(build_graph(), settings, source, batch_size=1, limit=2, family=4)
        self.assertEqual((summary["read"], summary["valid"], summary["predictions"]), (2, 2, 4))
        summary = run_source(build_graph(), settings, replace(source, path=self.root / "missing"))
        self.assertEqual(summary["rejected"], 1)
        self.assertEqual(summary["rejection_reasons"], {"read_error:FileNotFoundError": 1})
