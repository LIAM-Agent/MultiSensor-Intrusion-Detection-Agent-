"""Créer et exporter le tableau de bord SOC du jour 8 avec les API Kibana."""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
from uuid import NAMESPACE_URL, uuid5

from storage.elastic_index import ElasticError, KINDS, connect

DASHBOARD = "ids-soc-jour8"
INCIDENTS = "ids-soc-incidents-v1"
ALERTS = "ids-soc-alertes-v1"
TIME_FILTER = " | WHERE timestamp >= ?_tstart AND timestamp <= ?_tend"


def source(index, query):
    return {"type": "esql", "query": f"FROM {index}{TIME_FILTER} | {query}"}


def metric(index, title, query, column="total"):
    return {"type": "metric", "title": title, "data_source": source(index, query),
            "metrics": [{"type": "primary", "column": column}]}


def xy(index, title, query, field, *, layer="bar"):
    return {"type": "xy", "title": title, "layers": [{
        "type": layer, "data_source": source(index, query),
        "x": {"column": field}, "y": [{"column": "total"}],
    }]}


def distribution(index, title, field, limit=12):
    return xy(index, title,
              f"WHERE {field} IS NOT NULL | STATS total = COUNT(*) BY {field} | SORT total DESC | LIMIT {limit}",
              field)


def dashboard(time_range):
    metrics = [
        metric(ALERTS, "Alertes natives Suricata", "STATS total = COUNT(*)"),
        metric(INCIDENTS, "Incidents corrélés", "STATS total = COUNT(*)"),
        metric(INCIDENTS, "Réduction du volume de revue (%)",
               "STATS incidents = COUNT(*), alertes = SUM(native_alert_count) "
               "| EVAL total = CASE(alertes > 0, ROUND(100.0 * (alertes - incidents) / alertes, 2))"),
        metric(INCIDENTS, "Incidents avec Zeek et Suricata", "WHERE dual_sensor == true | STATS total = COUNT(*)"),
    ]
    panels = [
        xy(INCIDENTS, "Incidents par minute",
           "STATS total = COUNT(*) BY minute = DATE_TRUNC(1 minute, timestamp) | SORT minute", "minute",
           layer="line"),
        distribution(ALERTS, "Diagnostics checksum et autres alertes", "classification"),
        distribution(ALERTS, "Signatures Suricata les plus fréquentes", "signatures"),
        distribution(ALERTS, "Gravités natives Suricata", "severity"),
        distribution(ALERTS, "Principales IP sources", "source_ip", 10),
        distribution(ALERTS, "Principales IP destinations", "destination_ip", 10),
        distribution(ALERTS, "Protocoles des alertes", "protocols"),
        distribution(INCIDENTS, "Statut ML des incidents", "ml_status"),
    ]
    fields = ["timestamp", "incident_id", "capture_id", "priority", "sensors", "signatures",
              "source_ip", "destination_ip", "protocols", "ml_status", "validation_status"]
    detail = {"type": "data_table", "title": "Incidents récents et références",
              "data_source": source(INCIDENTS, "SORT timestamp DESC | LIMIT 200 | KEEP "
                                    + ", ".join(fields + ["native_alert_count"])),
              "rows": [{"column": field} for field in fields],
              "metrics": [{"column": "native_alert_count", "label": "Alertes natives"}]}
    placed = []

    def add(config, x, y, width, height):
        placed.append({"id": str(uuid5(NAMESPACE_URL, f"{DASHBOARD}/{config['title']}")),
                       "type": "vis", "config": config, "grid": {"x": x, "y": y, "w": width, "h": height}})

    for number, config in enumerate(metrics):
        add(config, number * 12, 0, 12, 6)
    for number, config in enumerate(panels):
        add(config, number % 2 * 24, 6 + number // 2 * 12, 24, 12)
    add(detail, 0, 54, 48, 16)
    controls = []
    for field, title in [("capture_id", "Capture"), ("signatures", "Signature"),
                         ("severity", "Gravité Suricata"), ("sensors", "Source de preuve")]:
        controls.append({"type": "options_list_control", "width": "medium", "grow": True,
                         "config": {"data_view_id": INCIDENTS, "field_name": field,
                                    "title": title, "selected_options": [], "single_select": False,
                                    "values_source": "field", "use_global_filters": True}})
    return {"title": "SOC · Corrélation Zeek et Suricata",
            "description": "CICIDS2017, vue à 128 preuves. Gain de volume à examiner. "
                           "Priorités heuristiques et statut de validation des incidents affichés.",
            "panels": placed, "pinned_panels": controls, "time_range": time_range}


def time_bounds(elastic):
    stats = elastic.request("POST", f"/{INCIDENTS},{ALERTS}/_search", {
        "size": 0, "aggs": {"first": {"min": {"field": "timestamp"}},
                            "last": {"max": {"field": "timestamp"}}},
    })["aggregations"]
    return {"from": datetime.fromtimestamp((stats["first"]["value"] - 1000) / 1000, timezone.utc).isoformat(),
            "to": datetime.fromtimestamp((stats["last"]["value"] + 1000) / 1000, timezone.utc).isoformat()}


def queries(config):
    for panel in config["panels"]:
        spec = panel["config"]
        if "data_source" in spec:
            yield spec["title"], spec["data_source"]["query"]
        for layer in spec.get("layers", []):
            yield spec["title"], layer["data_source"]["query"]


def provision(elastic, kibana, export):
    config = dashboard(time_bounds(elastic))
    for title, query in queries(config):
        result = elastic.request("POST", "/_query", {"query": query, "params": [
            {"_tstart": config["time_range"]["from"]}, {"_tend": config["time_range"]["to"]},
        ]})
        if not result["values"]:
            raise ElasticError(f"{title}: requête exécutée sans résultat")
    for kind in KINDS:
        index = f"ids-soc-{kind}-v1"
        if kibana.request("GET", f"/api/data_views/data_view/{index}", missing=True) is None:
            kibana.request("POST", "/api/data_views/data_view", {"data_view": {
                "id": index, "title": index, "name": f"SOC · {kind}", "timeFieldName": "timestamp",
            }})
    path = "/api/dashboards/" + DASHBOARD
    if kibana.request("GET", path, missing=True) is None:
        kibana.request("PUT", path, config)
    saved = kibana.request("GET", path)
    if len(saved["data"]["panels"]) != len(config["panels"]):
        raise ElasticError("Le tableau de bord enregistré a un nombre de panneaux inattendu.")
    payload = kibana.request("POST", "/api/saved_objects/_export", {"objects": [
        {"type": "dashboard", "id": DASHBOARD},
        *({"type": "index-pattern", "id": f"ids-soc-{kind}-v1"} for kind in KINDS),
    ], "includeReferencesDeep": True}, raw=True)
    export.write_bytes(payload)
    return {"dashboard": DASHBOARD, "panels": len(config["panels"]), "export": str(export)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--export", type=Path, default=Path("dashboard/soc-jour8.ndjson"))
    args = parser.parse_args()
    if args.export.exists():
        parser.error("Choisir un nouveau chemin d’export.")
    try:
        print(json.dumps(provision(connect(), connect(kibana=True), args.export), ensure_ascii=False))
    except (ElasticError, OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
