"""Contrats du frontend et interactions Streamlit sans services externes."""

from datetime import datetime
import unittest
from unittest.mock import patch

from streamlit.testing.v1 import AppTest

from config import PROJECT_ROOT
from frontend.services.catalog import analyses, reports, summary
from frontend.services.incidents import filter_incidents
from frontend.services.jobs import RunRequest, local_input, validate
from frontend.services.system import elastic_state


class FrontendTests(unittest.TestCase):
    def test_catalog_and_reports_use_real_files(self):
        available = {item.id: item for item in analyses()}
        item = available.get("day9")
        if item is None:
            self.skipTest("Archives locales du jour 9 absentes.")
        result = summary(item)
        self.assertGreater(result["alerts"], result["incidents"])
        self.assertGreater(result["non_checksum_reduction"], 0)
        files = reports(item)
        self.assertTrue(files["Rapport académique"].is_file())
        self.assertTrue(all(path.suffix in {".json", ".md", ".ndjson", ".csv", ".png"}
                            or path.name == "incidents.json.gz" for path in files.values()))

    def test_paths_and_parameters_reject_invalid_inputs(self):
        for path in (".env.elastic", "../../../.gitconfig", "README.md"):
            with self.subTest(path=path), self.assertRaises((ValueError, FileNotFoundError)):
                local_input(path, {".txt", ".csv", ".elastic"})
        with self.assertRaises(ValueError):
            validate(RunRequest("pcap", "anything.pcap", "capture invalide"))
        with self.assertRaises(ValueError):
            validate(RunRequest("csv", "anything.csv", "capture", batch=0))

    def test_filter_matches_evidence_and_period(self):
        row = {"capture_id": "x", "timestamp_start": "2017-07-05T14:00:00+00:00",
               "signatures": ["Signature"], "protocols": ["tcp"], "sensors": ["suricata"],
               "ml_status": "abstained", "evidence": [{"source_ip": "192.0.2.1",
                "destination_ip": "192.0.2.2", "severity": 2, "checksum": True}]}
        self.assertEqual(filter_incidents([row], capture="x", source="192.0.2.1", severity=2,
                                          start=datetime(2017, 7, 5, 13), protocol="tcp",
                                          signature="Signature", sensor="suricata", checksum=True,
                                          ml="abstained"), [row])
        self.assertEqual(filter_incidents([row], end=datetime(2017, 7, 5, 13)), [])
        self.assertEqual(filter_incidents([row], checksum=False), [])
        with self.assertRaises(ValueError):
            filter_incidents([row], source="pas-une-IP")

    def test_elasticsearch_unavailable_is_reported_without_reading_credentials(self):
        with (
            patch("frontend.services.system.socket.create_connection", side_effect=ConnectionRefusedError),
            patch("frontend.services.system.connect") as connect,
        ):
            self.assertIn("Indisponible", elastic_state())
            connect.assert_not_called()

    def test_overview_filters_details_and_download(self):
        if not any(item.id == "day9" for item in analyses()):
            self.skipTest("Archives locales du jour 9 absentes.")
        app = AppTest.from_file(str(PROJECT_ROOT / "frontend/app.py"), default_timeout=45).run()
        self.assertFalse(app.exception)
        self.assertTrue(any(metric.label == "Réduction du volume global" for metric in app.metric))
        app.switch_page("pages/incidents.py").run()
        box = next(widget for widget in app.selectbox if widget.label == "Diagnostic checksum")
        box.set_value(False).run()
        self.assertFalse(app.exception)
        self.assertTrue(any(tab.label == "Contexte Zeek" for tab in app.tabs))
        self.assertTrue(any(widget.label == "Consulter un incident" for widget in app.selectbox))
        app.switch_page("pages/reports.py").run()
        self.assertFalse(app.exception)
        self.assertTrue(app.download_button)
