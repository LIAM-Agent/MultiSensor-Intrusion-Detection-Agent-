"""Exécuter le graphe sur une source locale, un lot à la fois."""

import argparse
import json
from collections import Counter
from contextlib import nullcontext
from dataclasses import replace
from itertools import islice
from pathlib import Path
from time import perf_counter

from agents.correlator import CorrelationState
from config import Settings
from orchestration.graph import build_graph
from sensors.readers import Source, batches, prepared_metadata, records
from storage.soc_reports import soc_report_writer


def run_source(graph, settings, source, *, batch_size=512, limit=None, offset=0,
               family=10, metadata_path=None, output_dir=None, observe_batch=None,
               observation_lookup=None, observe_incidents=None):
    started = perf_counter()
    counters = dict(read=0, valid=0, rejected=0, compatible=0, predictions=0,
                    ml_signals=0, abstentions=0, native_alerts=0)
    abstention_reasons, rejection_reasons, quality = Counter(), Counter(), Counter()
    correlation, sizes, closures = Counter(), Counter(), Counter()
    stop = None if limit is None else offset + limit
    stream = islice(records(source), offset, stop)
    if metadata_path is not None:
        if source.sensor != "cicids2017" or limit is None:
            raise ValueError("Les métadonnées préparées nécessitent une tranche CICIDS2017 bornée.")
        metadata = prepared_metadata(metadata_path, source.capture_id, limit, start=offset)
        stream = (
            replace(record, metadata=metadata.get(record.source_row), metadata_path=str(metadata_path))
            for record in stream
        )

    graph_input = {"settings": settings, "model_family": family,
                   "correlation_state": CorrelationState(settings)}
    if observation_lookup is not None:
        graph_input["observation_lookup"] = observation_lookup
    multi_sensor_incidents = 0
    writer = soc_report_writer(output_dir) if output_dir is not None else nullcontext()
    with writer as append_reports:
        def consume_incidents(state):
            nonlocal multi_sensor_incidents
            correlation.update(state["correlation_stats"])
            sizes.update(incident.alert_count for incident in state["incidents"])
            closures.update(incident.closure_reason for incident in state["incidents"])
            multi_sensor_incidents += sum(len(incident.sensors) > 1 for incident in state["incidents"])
            if append_reports is not None:
                append_reports(state["report"] or ())
            if observe_incidents is not None:
                observe_incidents(state["incidents"])

        for batch in batches(stream, batch_size):
            state = graph.invoke({**graph_input, "records": batch})
            counters["read"] += len(batch)
            counters["valid"] += len(state["flows"])
            counters["rejected"] += sum(state["collection_rejections"].values())
            counters["compatible"] += state["compatible_count"]
            counters["predictions"] += len(state["predictions"])
            counters["ml_signals"] += sum(alert.model is not None for alert in state["alerts"])
            counters["native_alerts"] += sum(alert.model is None for alert in state["alerts"])
            counters["abstentions"] += len(state["abstentions"])
            abstention_reasons.update(item.reason for item in state["abstentions"])
            rejection_reasons.update(state["collection_rejections"])
            quality.update(flag for event in state["flows"] for flag in event.data_quality)
            if observe_batch is not None:
                observe_batch(state["flows"])
            consume_incidents(state)
        consume_incidents(graph.invoke({**graph_input, "finalize_correlation": True}))

    total_incidents = sum(sizes.values())
    eligible = correlation["eligible_alerts"]
    unique = correlation["unique_alerts"]
    return dict(counters, abstention_reasons=dict(abstention_reasons),
                rejection_reasons=dict(rejection_reasons), data_quality=dict(quality),
                correlation=dict(correlation), incidents=total_incidents,
                multi_sensor_incidents=multi_sensor_incidents,
                alerts_per_incident=dict(sorted(sizes.items())),
                incident_closures=dict(closures),
                mean_alerts_per_incident=round(unique / total_incidents, 4) if total_incidents else None,
                alert_reduction_percent=round(100 * (eligible - total_incidents) / eligible, 4) if eligible else None,
                elapsed_seconds=round(perf_counter() - started, 3))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sensor", choices=["cicids2017", "zeek", "suricata"])
    parser.add_argument("--input", type=Path)
    parser.add_argument("--capture-id", help="Identifiant de l'observation réseau")
    parser.add_argument("--encoding", default="utf-8-sig")
    parser.add_argument("--metadata", type=Path, help="Parquet corrélation du jour 2")
    parser.add_argument("--family", type=int, choices=[4, 10], default=10)
    parser.add_argument("--batch-size", type=int, default=512)
    parser.add_argument("--limit", type=int)
    parser.add_argument("--offset", type=int, default=0, help="Nombre de lignes de données à sauter")
    parser.add_argument("--output-dir", type=Path, help="Nouveau dossier des rapports JSON et Markdown")
    parser.add_argument("--elastic-prefix", help="Activer l'indexation avec un préfixe dédié à cette exécution")
    args = parser.parse_args()
    if args.batch_size <= 0 or (args.limit is not None and args.limit <= 0):
        parser.error("--batch-size et --limit doivent être positifs")
    if args.offset < 0:
        parser.error("--offset doit être positif ou nul")
    if bool(args.input) != bool(args.sensor):
        parser.error("--input et --sensor doivent être fournis ensemble")
    if args.capture_id == "":
        parser.error("--capture-id doit être non vide")
    if args.metadata and (args.sensor != "cicids2017" or args.limit is None):
        parser.error("--metadata nécessite --sensor cicids2017 et --limit")
    if args.output_dir is not None and (args.input is None or args.output_dir.exists()):
        parser.error("--output-dir nécessite une source et un nouveau dossier")
    if args.elastic_prefix and (args.output_dir is None or args.elastic_prefix == "ids-soc"):
        parser.error("--elastic-prefix nécessite --output-dir et un préfixe distinct de ids-soc")

    settings = Settings.from_env()
    graph = build_graph()
    if args.input is None:
        graph.invoke({"settings": settings})
        print("Les quatre agents du graphe ont été exécutés à vide.")
        return

    source = Source(args.sensor, args.input, args.capture_id or args.input.name, args.encoding)
    exporter = None
    if args.elastic_prefix:
        from storage.elastic_index import PipelineExport
        exporter = PipelineExport(source, args.output_dir)
    summary = run_source(graph, settings, source, batch_size=args.batch_size, limit=args.limit,
                         offset=args.offset, family=args.family, metadata_path=args.metadata,
                         output_dir=args.output_dir, observe_incidents=exporter.append if exporter else None)
    if exporter:
        summary["elastic"] = exporter.publish(args.elastic_prefix)
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
