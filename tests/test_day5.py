"""Vérifications synthétiques du corrélateur et du rapporteur du jour 5."""

import json
import tempfile
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from agents.correlator import CorrelationState
from agents.detector import AlertRef, ModelScore
from agents.reporter import render_report
from config import Settings
from main import run_source
from orchestration.graph import build_graph
from sensors.events import NetworkEvent, Provenance
from sensors.normalize import normalize
from sensors.readers import Record, Source


START = datetime(2026, 12, 7, 9, 0, tzinfo=timezone.utc)


def fixture(event_id, seconds=0, **changes):
    event = NetworkEvent(
        event_id, "capture-synthetique", "suricata", "alert",
        Provenance("fixture-eve.json", 7, "synthetic-flow-id"),
        timestamp_start=START + timedelta(seconds=seconds),
        timestamp_precision="fractional_second_6",
        source_ip="192.0.2.1", destination_ip="192.0.2.2", source_port=12345,
        destination_port=443, protocol="tcp", signature="Motif de test", severity=2,
    )
    return replace(event, **changes)


def new_engine(lateness=120):
    return CorrelationState(Settings(Path("data"), Path("reports"), 60, lateness))


def process(engine, *events, finalize=True, refs=None, predictions=()):
    if refs is None:
        refs = tuple(AlertRef(event.event_id) for event in events if event.event_type == "alert")
    return engine.process(events, refs, predictions, (), finalize=finalize)


class DayFiveTests(unittest.TestCase):
    def test_two_sensors_same_bidirectional_flow(self):
        suricata = fixture("a")
        zeek = fixture("b", 3, sensor="zeek", event_type="flow", signature=None,
                       severity=None, source_ip="192.0.2.2", destination_ip="192.0.2.1",
                       source_port=443, destination_port=12345)
        incidents, stats = process(new_engine(), suricata, zeek, refs=(
            AlertRef("a"), AlertRef("b", observation="Comportement de test fourni explicitement"),
        ))
        [incident] = incidents
        self.assertEqual((stats["eligible_alerts"], incident.alert_count), (2, 2))
        self.assertEqual(incident.event_ids, ("a", "b"))
        self.assertEqual(incident.sensors, ("suricata", "zeek"))
        self.assertEqual(incident.source_ports, (443, 12345))
        self.assertEqual(incident.grouping_reasons, ("same_bidirectional_five_tuple",))
        self.assertEqual(incident.priority, "high")
        self.assertEqual(incident.validation_status, "unverified")
        self.assertEqual(incident.evidence[0].event.provenance.line, 7)
        self.assertEqual(sorted(s.signal_id for e in incident.evidence for s in e.signals),
                         list(incident.signal_ids))

    def test_different_hosts_and_captures_do_not_merge(self):
        incidents, _ = process(new_engine(), fixture("a"),
                               fixture("b", 1, destination_ip="192.0.2.3"),
                               fixture("c", 2, capture_id="other"))
        self.assertEqual({incident.event_ids for incident in incidents}, {("a",), ("b",), ("c",)})

    def test_window_boundary_and_no_temporal_chaining(self):
        incidents, _ = process(new_engine(), fixture("a"), fixture("b", 60), fixture("c", 61))
        self.assertEqual([item.event_ids for item in incidents], [("a", "b"), ("c",)])

    def test_broader_activity_requires_matching_signature_and_service(self):
        incidents, _ = process(new_engine(), fixture("a"), fixture("b", 1, source_port=12346),
                               fixture("c", 2, source_port=12347, signature="Différente"),
                               fixture("d", 3, source_port=12348, destination_port=80))
        self.assertEqual(incidents[0].grouping_reasons, ("same_signature_between_hosts_and_service",))
        self.assertEqual([item.alert_count for item in incidents], [2, 1, 1])

    def test_native_id_is_scoped_and_rejects_conflicting_fields(self):
        source = fixture("a", source_port=None)
        related = fixture("b", 3, source_port=None)
        conflict = fixture("c", 4, source_port=None, destination_ip="192.0.2.30")
        incidents, _ = process(new_engine(), source, related, conflict)
        self.assertEqual(incidents[0].grouping_reasons, ("same_sensor_native_flow_id",))
        self.assertEqual([item.alert_count for item in incidents], [2, 1])

    def test_minute_precision_distinguishes_certain_from_possible(self):
        first = fixture("a", timestamp_precision="minute")
        same_minute = fixture("b", timestamp_precision="minute")
        next_minute = fixture("c", 60, timestamp_precision="minute")
        incidents, _ = process(new_engine(), first, same_minute, next_minute)
        self.assertEqual([incident.temporal_match for incident in incidents],
                         ["certain_within_window", "possible_only"])
        self.assertEqual([incident.alert_count for incident in incidents], [2, 1])
        report = render_report(incidents[0])
        self.assertEqual(report.payload["timestamp_start"], "2026-12-07T09:00+00:00")
        self.assertEqual(report.payload["evidence"][0]["event"]["timestamp_start"],
                         "2026-12-07T09:00+00:00")

    def test_unknown_and_incompatible_clocks_stay_separate(self):
        incidents, _ = process(new_engine(), fixture("a"),
                               fixture("b", timestamp_start=START.replace(tzinfo=None)),
                               fixture("c", timestamp_start=None, timestamp_precision=None))
        self.assertEqual(len(incidents), 3)
        missing = next(incident for incident in incidents if incident.event_ids == ("c",))
        self.assertEqual(missing.closure_reason, "unusable_time")
        self.assertIsNone(missing.timestamp_start)

    def test_duplicates_and_out_of_order_across_batches(self):
        engine = new_engine()
        a = fixture("a", 45)
        self.assertEqual(process(engine, a, finalize=False)[0], [])
        _, stats = process(engine, a, finalize=False)
        self.assertEqual((stats["eligible_alerts"], stats["duplicates"], stats["unique_alerts"]), (1, 1, 0))
        self.assertEqual(process(engine, fixture("b", 30), finalize=False)[0], [])
        incidents, _ = process(engine, finalize=True)
        [incident] = incidents
        self.assertEqual(incident.event_ids, ("a", "b"))
        self.assertEqual(incident.timestamp_start, START + timedelta(seconds=30))
        self.assertEqual(incident.closure_reason, "end_of_input")
        self.assertEqual(process(engine, finalize=True)[0], [])

    def test_watermark_closes_and_late_signal_is_still_reported(self):
        engine = new_engine(lateness=15)
        process(engine, fixture("a"), finalize=False)
        ordinary_zeek = fixture("context", 100, sensor="zeek", event_type="flow")
        closed, _ = process(engine, ordinary_zeek, finalize=False)
        self.assertEqual(closed[0].closure_reason, "watermark")
        late, stats = process(engine, fixture("late", 1), finalize=False)
        self.assertEqual(stats["late_alerts"], 1)
        self.assertEqual(late[0].event_ids, ("late",))
        self.assertIn("arrived_after_watermark", late[0].limitations)

    def test_limit_closes_instead_of_dropping_evidence(self):
        engine = CorrelationState(Settings(Path("data"), Path("reports"), 60,
                                           correlation_max_groups=1))
        first, _ = process(engine, fixture("a"), fixture("b", destination_ip="192.0.2.3"),
                           finalize=False)
        end, _ = process(engine, finalize=True)
        self.assertEqual([first[0].closure_reason, end[0].closure_reason], ["capacity", "end_of_input"])
        self.assertEqual({first[0].event_ids, end[0].event_ids}, {("a",), ("b",)})

    def test_model_disagreement_and_independent_sources(self):
        flow = fixture("ml", sensor="cicids2017", event_type="flow", signature=None, severity=None)
        scores = (ModelScore("ml", "rf_10", "random_forest_score", 0.8, 0.7, 1),
                  ModelScore("ml", "if_10", "anomaly_score", 0.2, 0.8, 0))
        incidents, _ = process(new_engine(), flow, refs=(AlertRef("ml", "rf_10"),), predictions=scores)
        [incident] = incidents
        self.assertEqual(incident.sensors, ("cicids2017",))
        self.assertEqual(incident.models, ("if_10", "rf_10"))
        self.assertEqual(incident.priority, "medium")
        self.assertEqual(incident.evidence[0].predictions, scores)
        self.assertIn("model_decisions_disagree", incident.limitations)

    def test_severity_and_zeek_without_behavior_signal(self):
        alerts, stats = process(new_engine(), fixture("a", severity=1),
                                fixture("z", sensor="zeek", event_type="flow"))
        self.assertEqual(stats["eligible_alerts"], 1)
        self.assertEqual(alerts[0].priority, "high")
        self.assertEqual(alerts[0].sensors, ("suricata",))

    def test_langgraph_across_batches_with_abstention_and_behavior(self):
        graph = build_graph()
        engine = new_engine()
        alert = Record(Source("suricata", Path("synthetic-eve.json"), "synthetic"), 1, {
            "event_type": "alert", "timestamp": "2026-12-07T09:00:00.000000Z",
            "src_ip": "192.0.2.1", "dest_ip": "192.0.2.2", "src_port": 12345,
            "dest_port": 443, "proto": "TCP", "flow_id": 42,
            "alert": {"signature": "Fixture", "severity": 2},
        })
        zeek = Record(Source("zeek", Path("synthetic-conn.log"), "synthetic"), 1, {
            "ts": str(int(START.timestamp()) + 2) + ".000000",
            "id.orig_h": "192.0.2.1", "id.resp_h": "192.0.2.2", "id.orig_p": 12345,
            "id.resp_p": 443, "proto": "tcp", "uid": "Cfixture",
        })
        first = graph.invoke({"records": [alert], "correlation_state": engine})
        self.assertEqual(first["incidents"], [])
        self.assertIsNone(first["report"])
        self.assertEqual(len(first["abstentions"]), 1)
        second = graph.invoke({
            "records": [zeek], "correlation_state": engine,
            "behavior_alerts": [AlertRef(normalize(zeek)[0].event_id, observation="Fixture")],
        })
        self.assertEqual(second["incidents"], [])
        final = graph.invoke({"correlation_state": engine, "finalize_correlation": True})
        [incident] = final["incidents"]
        self.assertEqual(incident.sensors, ("suricata", "zeek"))
        self.assertEqual(incident.evidence[0].abstention.reason, "native_alert_without_ml_inference")
        self.assertIn("Fixture", final["report"][0].markdown)

    def test_json_markdown_files_and_metrics(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            source = folder / "synthetic-eve.json"
            row = {
                "event_type": "alert", "timestamp": "2026-12-07T09:00:00Z",
                "src_ip": "192.0.2.1", "dest_ip": "192.0.2.2", "src_port": 12345,
                "dest_port": 443, "proto": "TCP", "flow_id": 42,
                "alert": {"signature": "<script>fixture</script>", "severity": 2},
            }
            source.write_text((json.dumps(row) + "\n") * 2, encoding="utf-8")
            target = folder / "reports"
            summary = run_source(build_graph(), Settings(folder, target, 60),
                                 Source("suricata", source, "synthetic"), batch_size=1, output_dir=target)
            self.assertEqual((summary["incidents"], summary["alerts_per_incident"]), (1, {2: 1}))
            self.assertEqual(summary["alert_reduction_percent"], 50)
            self.assertEqual(summary["mean_alerts_per_incident"], 2)
            structured = json.loads((target / "incidents.json").read_text(encoding="utf-8"))
            item = structured["incidents"][0]
            self.assertEqual(item["validation_status"], "unverified")
            self.assertEqual([e["event"]["provenance"]["line"] for e in item["evidence"]], [1, 2])
            markdown = (target / "incidents.md").read_text(encoding="utf-8")
            self.assertIn("Recommandations de vérification", markdown)
            self.assertNotIn("<script>", markdown)
            self.assertIn(item["incident_id"], markdown)

    def test_incident_and_report_ignore_dataset_label(self):
        graph = build_graph()
        source = Source("cicids2017", Path("synthetic.csv"), "synthetic")
        fields = {
            "flow_id": "fixture", "timestamp": "07/07/2017 13:24", "flow_duration": "1000000",
            "total_fwd_packets": "2", "total_backward_packets": "3", "flow_packets_s": "5",
        }
        states = []
        for label in ("BENIGN", "ATTACK"):
            record = Record(source, 2, dict(fields, label=label), 0)
            event_id = normalize(record)[0].event_id
            decisions = {"alerts": [AlertRef(event_id, "rf_4")], "abstentions": [],
                         "predictions": [ModelScore(event_id, "rf_4", "random_forest_score", .8, .7, 1)]}
            with patch("agents.detector.model_pair") as models:
                models.return_value = ()
                # Injecter un signal déterministe à l'entrée du corrélateur.
                updates = graph.invoke({"records": [record], "model_family": 4})
            from agents.correlator import correlate_events
            from agents.reporter import build_soc_report

            correlated = correlate_events({**updates, **decisions})
            states.append(build_soc_report(correlated))
        self.assertEqual(states[0], states[1])
        self.assertEqual(states[0]["report"][0].payload["alert_count"], 1)
