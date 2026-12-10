"""Contrats d'indexation du jour 8 sans serveur."""

import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from dashboard.elastic_soc import dashboard, queries
from storage.elastic_index import ElasticError, PipelineExport, bulk, index_dataset, mappings, project_dataset, validate
from storage.incident_index import stable_id


class MemoryElastic:
    def __init__(self):
        self.schemas = {}
        self.docs = {}

    def request(self, method, path, payload=None, **kwargs):
        index, _, action = path[1:].partition("/")
        if action == "_mapping":
            return {index: {"mappings": self.schemas[index]}} if index in self.schemas else None
        if method == "PUT":
            self.schemas[index] = payload["mappings"]
            self.docs[index] = {}
        if action == "_bulk":
            lines = payload.splitlines()
            items = []
            for header, document in zip(lines[::2], lines[1::2]):
                identifier = json.loads(header)["index"]["_id"]
                status = 200 if identifier in self.docs[index] else 201
                self.docs[index][identifier] = json.loads(document)
                items.append({"index": {"_id": identifier, "status": status}})
            return {"items": items}
        if action == "_count":
            return {"count": len(self.docs[index])}
        return {}


class Day8Tests(unittest.TestCase):
    def test_mapping_strict(self):
        schema = mappings()["incidents"]["properties"]
        validate({"timestamp": "2017-07-05T12:42:00+00:00", "diagnostics": {"ids_other": 2}}, schema)
        for bad in ({"extra": 1}, {"timestamp": "2017-07-05T12:42:00"}, {"severity": "3"},
                    {"source_ip": "invalid"}, {"diagnostics": {"extra": 1}}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                validate(bad, schema)

    def test_projection_stable_and_idempotent(self):
        with TemporaryDirectory() as directory:
            log = Path(directory) / "eve.json"
            event = {"event_type": "alert", "timestamp": "2017-07-05T12:42:00+00:00",
                     "proto": "TCP", "alert": {"gid": 1, "signature": "SURICATA TCPv4 invalid checksum",
                                                "severity": 3}}
            raw = (json.dumps(event) + "\n").encode()
            log.write_bytes(raw)
            fingerprint = hashlib.sha256(raw).hexdigest()
            proof_id = stable_id("capture", "suricata", fingerprint, 1)
            incident_id = stable_id("incident-v1", "capture", [proof_id])
            proof = dict(incident_id=incident_id, proof_id=proof_id, path=str(log), sensor="suricata",
                         log_sha256=fingerprint, line=1, event_type="alert", classification=None, signal_count=1)
            incident = dict(incident_id=incident_id, capture_id="capture", priority="medium", sensors=["suricata", "zeek"],
                            ml_status="abstained", timestamp=event["timestamp"], signatures=[event["alert"]["signature"]],
                            proofs_ref={"file": "proofs.ndjson", "first_line": 1, "count": 1})
            documents = project_dataset([incident], [proof], "proofs.ndjson")
            self.assertEqual(documents, project_dataset([incident], [proof], "proofs.ndjson"))
            self.assertEqual(documents["alertes"][0]["classification"], "checksum_diagnostic")
            self.assertTrue(documents["incidents"][0]["dual_sensor"])
            client = MemoryElastic()
            self.assertEqual(index_dataset(client, documents), index_dataset(client, documents))
            self.assertEqual(sum(map(len, client.docs.values())), 3)
            with self.assertRaises(ValueError):
                project_dataset([incident], [{**proof, "proof_id": "f" * 64}], "proofs.ndjson")

    def test_bulk_reports_partial_failure(self):
        client = unittest.mock.Mock()
        client.request.return_value = {"items": [
            {"index": {"_id": "a", "status": 201}},
            {"index": {"_id": "b", "status": 400, "error": {"reason": "mapping"}}},
        ]}
        with self.assertRaisesRegex(ElasticError, "mapping"):
            bulk(client, "test", "id", [{"id": "a"}, {"id": "b"}])

    def test_bulk_retries_only_failed_documents(self):
        client = unittest.mock.Mock()
        client.request.side_effect = [
            {"items": [{"index": {"_id": "a", "status": 201}}, {"index": {"_id": "b", "status": 429}}]},
            {"items": [{"index": {"_id": "b", "status": 201}}]},
        ]
        with patch("storage.elastic_index.sleep"):
            bulk(client, "test", "id", [{"id": "a"}, {"id": "b"}])
        retry = client.request.call_args.args[2].splitlines()
        self.assertEqual(len(retry), 2)
        self.assertEqual(json.loads(retry[0])["index"]["_id"], "b")

    def test_offline_reports_and_retry_artifacts(self):
        from main import run_source
        from config import Settings
        from orchestration.graph import build_graph
        from sensors.readers import Source

        with TemporaryDirectory() as directory:
            log = Path(directory) / "eve.json"
            log.write_text(json.dumps({"event_type": "alert", "timestamp": "2017-07-05T12:42:00+00:00",
                                      "src_ip": "192.0.2.1", "dest_ip": "192.0.2.2", "proto": "TCP",
                                      "alert": {"signature": "Fixture", "severity": 2}}) + "\n")
            output = log.parent / "result"
            source = Source("suricata", log, "test")
            export = PipelineExport(source, output)
            result = run_source(build_graph(), Settings.from_env(), source, output_dir=output,
                                observe_incidents=export.append)
            self.assertEqual(result["incidents"], 1)
            with patch("storage.elastic_index.connect", side_effect=ElasticError("hors ligne")):
                self.assertEqual(export.publish("test")["status"], "failed")
            for name in ("incidents.json", "incidents.md", "elastic.incidents.ndjson", "elastic.proofs.ndjson"):
                self.assertTrue((output / name).stat().st_size)

    def test_dashboard_has_time_filters_and_requested_breakdowns(self):
        spec = dashboard({"from": "2017-07-05T12:00Z", "to": "2017-07-05T13:00Z"})
        self.assertEqual(len(list(queries(spec))), 13)
        self.assertTrue(all("?_tstart" in query for _, query in queries(spec)))
        self.assertEqual({control["config"]["field_name"] for control in spec["pinned_panels"]},
                         {"capture_id", "severity", "signatures", "sensors"})
