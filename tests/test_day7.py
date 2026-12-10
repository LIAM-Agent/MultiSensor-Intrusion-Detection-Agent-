"""Contrats du jour 7, sur fixtures unitaires indépendantes des mesures réelles."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import unittest

from agents.correlator import CorrelationState
from agents.detector import AlertRef
from config import PROJECT_ROOT, Settings
from orchestration.incidents import Evidence
from sensors.diagnostics import alert_class, reduction
from sensors.events import NetworkEvent, Provenance
from storage.incident_index import project


def event(n):
    return NetworkEvent(
        f"event-{n}", "capture-test", "suricata", "alert",
        Provenance("eve.json", n, "native-flow"),
        timestamp_start=datetime(2026,12,8,12,tzinfo=timezone.utc)+timedelta(seconds=n),
        timestamp_precision="fractional_second_6", source_ip="192.0.2.1",
        destination_ip="192.0.2.2", source_port=1234, destination_port=443,
        protocol="tcp", signature="SURICATA TCPv4 invalid checksum", severity=3,
    )


def run(events, limit):
    engine = CorrelationState(Settings(Path("."), Path("."), 60, correlation_max_evidence=limit))
    return engine.process(events, [AlertRef(e.event_id) for e in events], (), (), finalize=True)


class DaySevenTests(unittest.TestCase):
    def test_diagnostic_rule_is_metadata_classification_only(self):
        original={"gid":1, "signature_id":2200074, "signature":"SURICATA TCPv4 invalid checksum"}
        before=original.copy()
        self.assertEqual(alert_class(original), "checksum_diagnostic")
        self.assertEqual(original,before)
        self.assertEqual(alert_class({"gid":1,"signature":"SURICATA Ethertype unknown"}), "suricata_other")
        self.assertEqual(alert_class({"gid":1,"signature":"ET INFO checksum test"}), "ids_other")
        self.assertEqual(alert_class({**original,"gid":2}), "suricata_other")

    def test_limits_keep_all_native_proofs(self):
        events=[event(i) for i in range(5)]
        for limit, counts in ((1,[1]*5),(2,[2,2,1]),(4,[4,1]),(8,[5])):
            incidents, stats=run(events,limit)
            self.assertEqual([item.alert_count for item in incidents],counts)
            self.assertEqual(stats["unique_alerts"],5)
            self.assertEqual({ref for item in incidents for ref in item.event_ids}, {e.event_id for e in events})

    def test_limit_never_extends_the_window(self):
        first=event(0)
        second=replace(event(1),timestamp_start=first.timestamp_start+timedelta(seconds=61))
        self.assertEqual(len(run([first,second],512)[0]),2)

    def test_reduction_uses_the_selected_population(self):
        self.assertIsNone(reduction(0,0))
        self.assertEqual(reduction(100,25),75)
        self.assertEqual(reduction(10,8),20)
        with self.assertRaises(ValueError):
            reduction(10,11)

    def test_index_has_stable_id_and_all_contextual_proof_references(self):
        native=event(1)
        [incident],_=run([native],64)
        zeek=replace(event(2),sensor="zeek",event_type="flow",
                     provenance=Provenance("conn.log",12,"zeek-uid"))
        enriched=replace(incident,sensors=("suricata","zeek"),
                         evidence=incident.evidence+(Evidence(zeek,(),(),None),))
        hashes={"suricata":"a"*64,"zeek":"b"*64}
        classes={1:"checksum_diagnostic"}
        pointer={"file":"proofs.ndjson","first_line":1}
        doc,proofs=project(enriched,hashes,classes,pointer)
        self.assertEqual(doc["alert_count"],1)
        self.assertEqual(len(proofs),2)
        self.assertEqual(proofs[1]["signal_count"],0)
        self.assertEqual(doc["proofs_ref"]["count"],2)
        self.assertEqual(doc["diagnostics"],{"checksum_diagnostic":1})
        moved=replace(native,provenance=replace(native.provenance,path="new/eve.json"))
        [moved_incident],_=run([moved],64)
        relocated,_=project(moved_incident,hashes,classes,pointer)
        self.assertEqual(doc["incident_id"],relocated["incident_id"])
        mapping=json.loads((PROJECT_ROOT/"storage/incident-index-v1.json").read_text())
        self.assertEqual(set(doc),set(mapping["mappings"]["properties"]))
