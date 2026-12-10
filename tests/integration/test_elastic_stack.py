"""Vérifications en lecture seule sur la pile locale provisionnée du jour 8."""

import json
from pathlib import Path
import unittest

from dashboard.elastic_soc import DASHBOARD, dashboard, queries, time_bounds
from storage.elastic_index import connect


class ElasticStackTests(unittest.TestCase):
    def test_services_and_index_counts(self):
        elastic = connect()
        kibana = connect(kibana=True)
        self.assertEqual(elastic.request("GET", "/")["version"]["number"], "9.6.0")
        self.assertIn(elastic.request("GET", "/_cluster/health")["status"], {"green", "yellow"})
        status = kibana.request("GET", "/api/status")
        self.assertEqual(status["version"]["number"], "9.6.0")
        self.assertEqual(status["status"]["overall"]["level"], "available")
        expected = json.loads(Path("reports/output/jour7/validation-index.json").read_text())
        for kind, key in {"incidents": "incidents", "preuves": "proofs", "alertes": "alerts"}.items():
            index = f"ids-soc-{kind}-v1"
            self.assertEqual(elastic.request("GET", f"/{index}/_count")["count"], expected[key])
            view = kibana.request("GET", f"/api/data_views/data_view/{index}")["data_view"]
            self.assertEqual(view["timeFieldName"], "timestamp")

    def test_saved_dashboard_queries(self):
        elastic = connect()
        kibana = connect(kibana=True)
        bounds = time_bounds(elastic)
        config = dashboard(bounds)
        saved = kibana.request("GET", f"/api/dashboards/{DASHBOARD}")["data"]
        self.assertEqual(len(saved["panels"]), len(config["panels"]))
        self.assertEqual({panel["config"]["field_name"] for panel in saved["pinned_panels"]},
                         {panel["config"]["field_name"] for panel in config["pinned_panels"]})
        self.assertEqual(list(queries(saved)), list(queries(config)))
        for title, query in queries(saved):
            with self.subTest(title=title):
                result = elastic.request("POST", "/_query", {"query": query, "params": [
                    {"_tstart": bounds["from"]}, {"_tend": bounds["to"]},
                ]})
                self.assertTrue(result["values"])
